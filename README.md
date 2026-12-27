# SocField Security Gate

A GitHub Action that fails a CI/CD job when the repository contains leaked secrets or webshell signatures, and, with a SocField API key, adds your workspace and domain status to the job summary.

No dependencies: one JavaScript file that uses only Node.js built-ins.

## Usage

Save as `.github/workflows/socfield-security.yml`:

```yaml
name: SocField Security Gate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  socfield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: socfield-sec/scan-action@v1
        with:
          api-key: ${{ secrets.SF_API_KEY }}
          domain: shop.example
```

The repository scan needs no account: leave out `with:` to run it alone.

For the workspace check, create an API key in the SocField console with the scopes `domains:read` and `analytics:read`, and save it as the repository secret `SF_API_KEY`. GitHub does not pass secrets to workflows of pull requests from forks, so those runs do the repository scan only.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `api-key` | no | | SocField workspace API key (`sf_live_...`) for live posture and domain verification |
| `domain` | no | | Hostname to verify in your SocField workspace, for example `shop.example`. Needs `api-key` |
| `base-url` | no | `https://socfield.com` | SocField hub to query. https only |
| `scan-secrets` | no | `true` | Scan repository files for leaked keys, tokens and PHP / Node.js webshell signatures |
| `fail-on` | no | `critical` | Minimum severity that fails the job: `critical`, `high` or `none` |
| `timeout-ms` | no | `10000` | Timeout of each API request in milliseconds (at most 60000) |

## Outputs

| Output | Description |
| --- | --- |
| `status` | `passed` or `failed`: the result of the repository scan |
| `findings-count` | Total number of local findings |
| `posture-summary` | Workspace and domain status when `api-key` is supplied, otherwise empty |

## What is detected

| Rule | Matches | Severity |
| --- | --- | --- |
| `aws-access-key` | AWS access key IDs (`AKIA...`) | critical |
| `stripe-live-key` | Stripe live secret keys (`sk_live_...`) | critical |
| `private-key` | `-----BEGIN ... PRIVATE KEY-----` headers | critical |
| `socfield-token` | `sf_live_...` and `sf_acct_...` tokens | critical |
| `php-eval-base64` | `eval(base64_decode(` | critical |
| `php-request-command` | `shell_exec($_`, `passthru($_`, `system($_` | critical |
| `node-eval-buffer` | `eval(Buffer.from(` | critical |
| `node-request-command` | `exec(req.query`, `execSync(req.body` and similar | critical |

A webshell rule that matches in a documentation file (`.md`, `.mdx`, `.markdown`, `.rst`, `.adoc`) is `high`: it is reported as a warning and fails the job only with `fail-on: high`.

Findings appear as annotations on the file and line, and in the job summary. The matched value is never printed.

## What fails the job

Only the repository scan. The workspace check is advisory: an invalid key, a network error, an unverified domain or recorded attacks produce a warning or a summary line, and the job result stays the same. The job also fails if the Action itself stops on an internal error.

## Limits

- Scans the checked-out files, not the git history.
- Skips `.git`, `node_modules`, `vendor`, symbolic links, binary files and files over 1 MB.
- Pattern matching only: obfuscated code and other secret formats pass, and test fixtures that look like a secret are reported. There is no allow-list; `fail-on: none` turns every finding into a warning.
- It does not scan for CVEs or vulnerable dependencies.

## License

MIT, see `LICENSE`.
