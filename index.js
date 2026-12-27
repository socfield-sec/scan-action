'use strict';

/**
 * SocField Security Gate (socfield-sec/scan-action). Node.js built-ins only.
 *
 * 1. Local gate: scans the checked-out files for leaked secrets and webshell signatures. Only this can fail the job.
 * 2. Optional workspace check (`api-key`): GET me.php, domains.php and analytics.php of the SocField Developer API. Advisory only.
 *
 * A matched value is never printed, annotated or written to the summary.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor']);
const DOC_EXTENSIONS = new Set(['.md', '.mdx', '.markdown', '.rst', '.adoc']);
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_ANNOTATIONS = 50;
const MAX_SUMMARY_ROWS = 100;
const RANK = { high: 1, critical: 2 };
const DEFAULT_BASE_URL = 'https://socfield.com';

// Titles must not spell out a signature, or the gate would report its own source.
const RULES = [
  { id: 'aws-access-key', kind: 'secret', title: 'AWS access key ID', re: /(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])/g },
  { id: 'stripe-live-key', kind: 'secret', title: 'Stripe live secret key', re: /(?<![A-Za-z0-9_])sk_live_[A-Za-z0-9]{16,}/g },
  { id: 'private-key', kind: 'secret', title: 'Private key header', re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g },
  { id: 'socfield-token', kind: 'secret', title: 'SocField API token', re: /(?<![A-Za-z0-9_])sf_(?:live|acct)_[a-f0-9]{40}(?![A-Za-z0-9])/g },
  { id: 'php-eval-base64', kind: 'webshell', title: 'PHP eval of base64 data', re: /(?<![\w$>:])eval\s*\(\s*(?:@\s*)?base64_decode\s*\(/gi },
  { id: 'php-request-command', kind: 'webshell', title: 'PHP superglobal passed to a shell command', re: /(?<![\w$>:])(?:shell_exec|passthru|system)\s*\(\s*(?:@\s*)?\$_/gi },
  { id: 'node-eval-buffer', kind: 'webshell', title: 'Node.js eval of a decoded buffer', re: /(?<![\w$.])eval\s*\(\s*Buffer\s*\.\s*from\s*\(/g },
  { id: 'node-request-command', kind: 'webshell', title: 'Node.js request data passed to a shell command', re: /(?:(?<![\w$.])|child_process(?:['"]\s*\))?\s*\.\s*)exec(?:Sync)?\s*\(\s*req\s*\.\s*(?:query|body|params|headers)\b/g },
];

/** `INPUT_<NAME>` as the runner sets it: upper case, hyphens kept. */
function input(name, fallback = '') {
  const value = (process.env[`INPUT_${name.toUpperCase()}`] || '').trim();
  return value === '' ? fallback : value;
}

/** Workflow command escaping (message, then property). */
const data = (value) => String(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const prop = (value) => data(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
/** One line without control characters, so a server or file name can never start a workflow command. */
const clean = (value) => String(value).replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, ' ');
const md = (value) => clean(value).replace(/[\\`*_[\]<>|#~]/g, '\\$&');

const log = (message) => console.log(clean(message));
const warn = (message) => console.log(`::warning::${data(clean(message))}`);

/** Findings of one file, at most one per rule and line. A webshell signature in a documentation file is `high`, everything else `critical`. */
function scanText(file, text) {
  const findings = [];
  const isDoc = DOC_EXTENSIONS.has(path.extname(file).toLowerCase());
  for (const rule of RULES) {
    let line = 1;
    let lastLine = 0;
    let newline = text.indexOf('\n');
    for (const match of text.matchAll(rule.re)) {
      while (newline !== -1 && newline < match.index) {
        line += 1;
        newline = text.indexOf('\n', newline + 1);
      }
      if (line === lastLine) continue;
      lastLine = line;
      const severity = rule.kind === 'webshell' && isDoc ? 'high' : 'critical';
      findings.push({ file, line, rule: rule.id, title: rule.title, severity });
    }
  }
  return findings;
}

/** Text of a file, or null for a binary one. UTF-16 LE (the Windows PowerShell default) is decoded, not skipped. */
function decode(buffer) {
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) return buffer.toString('utf16le', 2);
  return buffer.subarray(0, 8000).includes(0) ? null : buffer.toString('utf8');
}

/** Walks the workspace. Symbolic links are not followed. */
function scanWorkspace(root) {
  const findings = [];
  const stats = { scanned: 0, binary: 0, large: 0, unreadable: 0 };
  const pending = [''];
  while (pending.length > 0) {
    const dir = pending.pop();
    let entries;
    try {
      entries = fs.readdirSync(path.join(root, dir), { withFileTypes: true });
    } catch {
      stats.unreadable += 1;
      continue;
    }
    for (const entry of entries) {
      const relative = dir === '' ? entry.name : `${dir}/${entry.name}`;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) pending.push(relative);
        continue;
      }
      if (!entry.isFile()) continue;
      try {
        const full = path.join(root, relative);
        if (fs.statSync(full).size > MAX_FILE_BYTES) {
          stats.large += 1;
          continue;
        }
        const text = decode(fs.readFileSync(full));
        if (text === null) {
          stats.binary += 1;
          continue;
        }
        stats.scanned += 1;
        for (const finding of scanText(relative, text)) findings.push(finding);
      } catch {
        stats.unreadable += 1;
      }
    }
  }
  findings.sort((a, b) => RANK[b.severity] - RANK[a.severity] || a.file.localeCompare(b.file) || a.line - b.line);
  return { findings, stats };
}

/** One authenticated GET. Never throws, never follows a redirect (the key stays on the named hub). */
async function apiGet(base, endpoint, key, timeoutMs) {
  let status;
  let body = null;
  try {
    const response = await fetch(`${base}/api/v1/public/${endpoint}`, {
      headers: { Authorization: `Bearer ${key}`, Accept: 'application/json', 'User-Agent': 'socfield-scan-action/1' },
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    status = response.status;
    const raw = await response.text();
    try {
      body = JSON.parse(raw);
    } catch {
      body = null;
    }
  } catch (error) {
    if (error && error.name === 'TimeoutError') return { ok: false, error: `timed out after ${timeoutMs} ms` };
    return { ok: false, error: `network error (${(error && error.cause && error.cause.code) || (error && error.name) || 'unknown'})` };
  }
  if (status >= 200 && status < 300 && body && body.ok === true) return { ok: true, data: body };
  const detail = body && body.error && typeof body.error === 'object' ? `${body.error.code}: ${body.error.message}` : 'not a SocField API reply';
  return { ok: false, error: clean(`HTTP ${status}, ${detail}`) };
}

/** Bare lower-case hostname of `shop.example`, `https://shop.example/path`, ... or '' when it is not one. */
function hostnameOf(value) {
  try {
    return new URL(value.includes('://') ? value : `https://${value}`).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return '';
  }
}

/** Advisory workspace, domain and 24 h traffic summary. Every problem is a warning; the job result does not depend on it. */
async function checkWorkspace({ baseUrl, apiKey, domain, timeoutMs }) {
  const unavailable = (reason) => {
    warn(`SocField workspace check skipped: ${reason}`);
    return `unavailable: ${clean(reason)}`;
  };
  if (!/^[\x21-\x7e]+$/.test(apiKey)) return unavailable('api-key contains spaces, line breaks or non-ASCII characters');
  let base;
  try {
    const url = new URL(baseUrl);
    if (url.protocol !== 'https:') return unavailable('base-url must use https');
    base = url.origin + url.pathname.replace(/\/+$/, '');
  } catch {
    return unavailable('base-url is not a valid URL');
  }

  const me = await apiGet(base, 'me.php', apiKey, timeoutMs);
  if (!me.ok) return unavailable(`me.php: ${me.error}`);
  const workspace = me.data.workspace || {};
  const parts = [`workspace "${clean(workspace.name)}" (plan ${clean(workspace.plan)})`];

  if (domain !== '') {
    const host = hostnameOf(domain);
    const reply = host === '' ? { ok: false, error: 'the domain input is not a hostname' } : await apiGet(base, `domains.php?q=${encodeURIComponent(host)}`, apiKey, timeoutMs);
    if (!reply.ok) {
      warn(`SocField domain check failed: ${reply.error}`);
      parts.push('domain not checked');
    } else {
      const site = (Array.isArray(reply.data.websites) ? reply.data.websites : []).find((w) => w.hostname === host);
      if (!site) {
        warn(`SocField: ${host} is not a website of this workspace.`);
        parts.push(`${host}: not in this workspace`);
      } else {
        const verified = site.verified === true;
        if (site.status !== 'active' || !verified) warn(`SocField: ${host} is not active and verified (status ${site.status}).`);
        parts.push(`${host}: ${clean(site.status)}, ${verified ? 'verified' : 'not verified'}`);
      }
    }
  }

  const analytics = await apiGet(base, 'analytics.php?range=24h', apiKey, timeoutMs);
  if (analytics.ok && analytics.data.kpi) {
    const { attacks, blocked } = analytics.data.kpi;
    parts.push(`workspace last 24h: ${Number(attacks) || 0} attacks, ${Number(blocked) || 0} blocked events`);
  } else {
    warn(`SocField analytics check failed: ${analytics.error || 'no summary in the reply'}`);
    parts.push('24h analytics not available');
  }
  return parts.join('; ');
}

function annotate(findings, blocks) {
  const shown = { error: 0, warning: 0 };
  for (const finding of findings) {
    const level = blocks(finding) ? 'error' : 'warning';
    if (shown[level] >= MAX_ANNOTATIONS) continue;
    shown[level] += 1;
    console.log(`::${level} file=${prop(finding.file)},line=${finding.line},title=${prop(`SocField ${finding.rule}`)}::${data(`${finding.title} (${finding.severity})`)}`);
  }
}

function report({ status, failOn, scanSecrets, findings, stats, posture }) {
  const out = ['## SocField Security Gate', '', `**Result: ${status}** (fail-on: \`${failOn}\`)`, '', '### Repository scan', ''];
  if (!scanSecrets) {
    out.push('Skipped (`scan-secrets: false`).');
  } else {
    out.push(`${findings.length} finding(s) in ${stats.scanned} text file(s). Skipped: ${stats.binary} binary, ${stats.large} over 1 MB, ${stats.unreadable} unreadable, plus \`.git\`, \`node_modules\` and \`vendor\`.`);
    if (findings.length > 0) {
      out.push('', '| Severity | Finding | File | Line |', '| --- | --- | --- | --- |');
      for (const f of findings.slice(0, MAX_SUMMARY_ROWS)) out.push(`| ${f.severity} | ${md(f.title)} | ${md(f.file)} | ${f.line} |`);
      if (findings.length > MAX_SUMMARY_ROWS) out.push('', `${findings.length - MAX_SUMMARY_ROWS} more not listed.`);
      out.push('', 'Rotate any real secret: deleting the line does not remove it from git history.');
    }
  }
  out.push('', '### SocField workspace', '', posture === '' ? 'Not checked (no `api-key`).' : md(posture), '');
  return out.join('\n');
}

/** Appends to a runner file (`GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`); absent outside GitHub Actions. */
function appendRunnerFile(variable, content) {
  const file = process.env[variable];
  if (!file) return;
  try {
    fs.appendFileSync(file, content, 'utf8');
  } catch (error) {
    warn(`Could not write ${variable}: ${error.code || error.message}`);
  }
}

async function run() {
  const apiKey = input('api-key');
  for (const line of apiKey.split(/\r?\n/)) {
    if (line.trim() !== '') console.log(`::add-mask::${data(line.trim())}`);
  }
  const domain = input('domain');
  const scanSecrets = input('scan-secrets', 'true').toLowerCase() !== 'false';
  let failOn = input('fail-on', 'critical').toLowerCase();
  if (!['critical', 'high', 'none'].includes(failOn)) {
    warn(`Unknown fail-on "${failOn}"; using "high", the strictest level.`);
    failOn = 'high';
  }
  const wanted = Number(input('timeout-ms', '10000'));
  const timeoutMs = Number.isInteger(wanted) && wanted > 0 ? Math.min(wanted, 60000) : 10000;

  let findings = [];
  let stats = { scanned: 0, binary: 0, large: 0, unreadable: 0 };
  if (scanSecrets) {
    ({ findings, stats } = scanWorkspace(process.env.GITHUB_WORKSPACE || process.cwd()));
    if (stats.scanned === 0) warn('No text files were scanned. Run actions/checkout before this step.');
    if (stats.unreadable > 0) warn(`${stats.unreadable} file(s) or folder(s) could not be read and were not scanned.`);
  }

  const blocks = (finding) => failOn !== 'none' && RANK[finding.severity] >= RANK[failOn];
  const blocking = findings.filter(blocks).length;
  const status = blocking > 0 ? 'failed' : 'passed';
  annotate(findings, blocks);
  if (blocking > 0) process.exitCode = 1;

  let posture = '';
  if (apiKey !== '') {
    posture = await checkWorkspace({ baseUrl: input('base-url', DEFAULT_BASE_URL), apiKey, domain, timeoutMs });
  } else if (domain !== '') {
    log('The domain input is ignored without api-key.');
  }

  appendRunnerFile('GITHUB_STEP_SUMMARY', report({ status, failOn, scanSecrets, findings, stats, posture }));
  const outputs = { status, 'findings-count': String(findings.length), 'posture-summary': posture };
  appendRunnerFile('GITHUB_OUTPUT', Object.entries(outputs).map(([name, value]) => {
    const delimiter = `ghadelimiter_${crypto.randomUUID()}`;
    return `${name}<<${delimiter}\n${value}\n${delimiter}\n`;
  }).join(''));

  log(`SocField Security Gate ${status}: ${findings.length} finding(s), ${blocking} at or above fail-on=${failOn}.`);
  if (posture !== '') log(`SocField posture: ${posture}`);
}

module.exports = { run, scanText };

if (require.main === module) {
  run().catch((error) => {
    // Fail closed: a gate that crashed must not report success.
    console.log(`::error::${data(clean(`SocField Security Gate stopped on an internal error: ${(error && error.message) || error}`))}`);
    process.exitCode = 1;
  });
}
