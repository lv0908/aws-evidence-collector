# Changelog

## 0.1.0 - 2026-12-30

First release.

- 36 read-only controls across the five Cyber Essentials technical areas
  (firewalls, secure configuration, security update management, user access
  control, malware protection) plus logging and backups.
- Evidence folder per run: Markdown and HTML summaries, CSV, JSON, one report
  per control, raw JSON for every AWS call, `commands-run.log` with equivalent
  CLI commands, and a SHA-256 manifest. Optional zip.
- Read-only allowlist enforced in the collector and by a botocore hook on every
  client. Tests check the allowlist, the source code and the IAM policy.
- Lambda environment variable values and user data are redacted before saving.
- Least-privilege IAM policy, GitHub Actions and Azure DevOps examples.
- 223 tests with fake clients and moto on Python 3.10 to 3.13.
