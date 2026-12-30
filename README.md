# aws-evidence-collector

[![CI](https://github.com/lv0908/aws-evidence-collector/actions/workflows/ci.yml/badge.svg)](https://github.com/lv0908/aws-evidence-collector/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A read-only command line tool that collects evidence from an AWS account for
security controls and saves it in one folder an auditor can review: a result
for each control, the raw API responses behind it, and a log of every AWS call
that was made.

It covers 36 controls. They are grouped under the five Cyber Essentials
technical areas (firewalls, secure configuration, security update management,
user access control, malware protection) as a guide, plus logging and backups,
which most audits also ask about. It is not an official Cyber Essentials tool,
and a PASS here is not a certification.

- **Read-only.** Only the Describe, List and Get calls in
  [`allowlist.py`](src/aws_evidence_collector/allowlist.py) can be made. Every
  call is checked twice (in the tool and by a botocore hook on each client),
  and tests fail the build if the code calls anything else.
- **No secret values.** Calls that return secrets, user data or code (Secrets
  Manager, SSM parameters, S3 objects, EC2 user data) are never allowed, and
  Lambda environment variable values are replaced with `<redacted>` before
  anything is saved. Access key IDs are masked in the results.
- **Evidence an auditor can check.** Each result links to the raw JSON
  response it came from, `commands-run.log` lists every call with an
  equivalent AWS CLI command, and `manifest.json` holds a SHA-256 of every
  file so later changes can be detected.
- **Several formats.** Markdown and HTML summaries, CSV, JSON, one report per
  control, and an optional zip of the whole folder.
- **Tested without AWS.** 223 tests on Python 3.10 to 3.13, using fake
  clients and [moto](https://github.com/getmoto/moto) (an in-memory fake of
  AWS).

## What it produces

```text
evidence-123456789012-20261230T090000Z/
├── summary.md          overview by area, every control, failed items, errors
├── summary.html        the same as a single page you can open in a browser
├── results.csv         one row per resource checked
├── results.json        everything above, for scripts
├── controls/
│   ├── FW-01.md        what is checked, how to fix it, results, evidence links
│   ├── FW-01.json
│   └── ...
├── raw/
│   ├── 0001_sts_global_get_caller_identity.json
│   ├── 0003_ec2_eu-west-1_describe_security_groups.json
│   └── ...             one file per AWS call: parameters, time, response
├── commands-run.log    every call in order, with an equivalent CLI command
└── manifest.json       SHA-256 of every file, account, regions, caller
```

A full example, from a deliberately weak test account, is in
[`docs/sample`](docs/sample/summary.md). It was made with moto, which
doesn't implement four of the APIs used, so those controls show ERROR there.

## Controls

| ID | Area | Control |
|---|---|---|
| FW-01 | Firewalls | No admin or database ports open to the internet |
| FW-02 | Firewalls | Default security groups block all traffic |
| FW-03 | Firewalls | Other ports open to the internet are reviewed |
| SC-01 | Secure configuration | S3 Block Public Access is on for the account |
| SC-02 | Secure configuration | S3 buckets block public access |
| SC-03 | Secure configuration | S3 buckets have default encryption |
| SC-04 | Secure configuration | S3 buckets refuse unencrypted (HTTP) requests |
| SC-05 | Secure configuration | EBS volumes are encrypted |
| SC-06 | Secure configuration | RDS storage is encrypted |
| SC-07 | Secure configuration | RDS instances are not publicly accessible |
| SC-08 | Secure configuration | EC2 instances require IMDSv2 |
| SU-01 | Security update management | EC2 instances are managed by Systems Manager |
| SU-02 | Security update management | Managed instances are patch compliant |
| SU-03 | Security update management | No critical or high vulnerabilities open longer than 14 days |
| SU-04 | Security update management | RDS minor version upgrades are automatic |
| SU-05 | Security update management | Lambda functions use supported runtimes |
| UA-01 | User access control | Root user has MFA |
| UA-02 | User access control | Root user has no access keys |
| UA-03 | User access control | Root user is not used day to day |
| UA-04 | User access control | IAM users with a console password have MFA |
| UA-05 | User access control | IAM user access keys are rotated and in use |
| UA-06 | User access control | People sign in through IAM Identity Center |
| UA-07 | User access control | Password policy meets the minimum length |
| UA-08 | User access control | No IAM user has admin rights attached directly |
| MP-01 | Malware protection | GuardDuty is on in every region |
| MP-02 | Malware protection | Malware scanning covers running workloads |
| MP-03 | Malware protection | Inspector scans EC2 instances and container images |
| LG-01 | Logging and monitoring | CloudTrail records all regions |
| LG-02 | Logging and monitoring | CloudTrail log files are validated and encrypted |
| LG-03 | Logging and monitoring | VPC flow logs are on |
| LG-04 | Logging and monitoring | Load balancer access logs are on |
| LG-05 | Logging and monitoring | AWS Config is recording |
| BK-01 | Backup and recovery | AWS Backup plans exist where there is data |
| BK-02 | Backup and recovery | Databases and instances have an AWS Backup recovery point |
| BK-03 | Backup and recovery | RDS automated backups are kept at least 7 days |
| BK-04 | Backup and recovery | S3 versioning is reviewed |

Each control's report says what is checked, why, and how to fix a FAIL. Run
`aws-evidence-collector --list-controls` to see the same list.

Statuses:

| Status | Meaning |
|---|---|
| PASS | The setting is in place for that resource |
| FAIL | The setting is missing or wrong |
| INFO | Shown for review, for example a port 443 rule on a public load balancer, or no resources of that type |
| ERROR | The evidence couldn't be read, usually AccessDenied or a service not available in the region |

A control's status is FAIL if any item fails, then ERROR, then PASS, then INFO.

## Quick start

You need Python 3.10 or later and AWS credentials for the account. Nothing
else is installed in the account.

```bash
git clone https://github.com/lv0908/aws-evidence-collector.git
cd aws-evidence-collector
pip install .

# With IAM Identity Center (SSO)
aws sso login --profile audit
aws-evidence-collector --profile audit --region eu-west-1 --region eu-west-2 --zip
```

In AWS CloudShell the credentials are already there:

```bash
git clone https://github.com/lv0908/aws-evidence-collector.git
cd aws-evidence-collector && pip3 install .
aws-evidence-collector --region eu-west-1 --zip
```

Example console output, from the moto test account (account ID is moto's):

```text
$ aws-evidence-collector --region eu-west-1
Account 123456789012 as arn:aws:sts::123456789012:user/moto
Regions: eu-west-1. Running 36 control(s), read-only.

ID     STATUS AREA                        P/F/I/E     CONTROL
FW-01  FAIL   Firewalls                   1/1/0/0     No admin or database ports open to the internet
FW-02  FAIL   Firewalls                   0/1/0/0     Default security groups block all traffic
FW-03  PASS   Firewalls                   1/0/0/0     Other ports open to the internet are reviewed
SC-01  FAIL   Secure configuration        0/1/0/0     S3 Block Public Access is on for the account
...
UA-02  PASS   User access control         1/0/0/0     Root user has no access keys
UA-03  INFO   User access control         0/0/1/0     Root user is not used day to day
UA-04  FAIL   User access control         0/1/0/0     IAM users with a console password have MFA
...
BK-04  INFO   Backup and recovery         0/0/1/0     S3 versioning is reviewed

36 controls: 4 pass, 25 fail, 3 info, 4 error. 38 AWS calls. Evidence in evidence-123456789012-20261230T090000Z
```

P/F/I/E is the number of items with each status.

## Options

| Option | What it does |
|---|---|
| `--profile NAME` | AWS CLI profile to use |
| `--region REGION` | Region to scan. Repeat for more. Default: the profile's region |
| `--all-regions` | Scan every region enabled for the account |
| `--output DIR`, `-o` | Evidence folder to create. Default: `evidence-<account>-<UTC time>` |
| `--controls IDS` | Only these controls, comma separated. Prefixes work: `FW,UA-0` |
| `--skip IDS` | Skip these controls |
| `--zip` | Also write a zip of the evidence folder |
| `--fail-on fail\|error\|never` | Exit with 1 if any control is FAIL (`fail`) or FAIL or ERROR (`error`). Default `never` |
| `--list-controls` | List the controls and exit |
| `--quiet`, `-q` | Only print the summary line |

Exit codes: 0 done, 1 `--fail-on` was met, 2 setup problem (bad option,
no region, credentials not working).

Global data (IAM, the account's S3 settings, buckets) is read once. Each S3
bucket is read in its own region, even if that region isn't in the scan list.
CloudTrail trails are read in their home region.

## IAM permissions

The tool needs read access only. Two options:

1. **Least privilege:** [`iam/evidence-collector-readonly.json`](iam/evidence-collector-readonly.json)
   allows exactly the 44 actions the tool uses and nothing else. A test keeps
   this file in step with the allowlist. With IAM Identity Center, add it as an
   inline policy on a permission set.
2. **AWS managed:** the `SecurityAudit` managed policy covers these reads in
   most accounts. If a control shows AccessDenied, add the policy above.

`sts:GetCallerIdentity` needs no permission.

The credential report (UA-03) is only read, never generated, because
generating it is a write call. Run `aws iam generate-credential-report` first
if you want UA-03 to show root usage.

## How read-only is enforced

1. Controls can't use boto3 directly. Every call goes through
   `Collector.call(service, operation)`, which refuses anything not in
   `ALLOWED_OPERATIONS` before a client is touched.
2. Every boto3 client also gets a botocore `before-call` hook with the same
   allowlist, so a call that skipped the first check is still stopped before
   it is sent.
3. Tests check that every allowlisted operation is a real Describe, List,
   Get or BatchGet operation in botocore, that none of the secret-reading
   operations in `NEVER_ALLOWED` are on the list, that every call in the
   source code uses a string literal from the allowlist, and that the IAM
   policy matches the allowlist exactly.
4. The IAM policy is the last layer: even a bug can't do more than read.

## Running on a schedule

[`examples/github-actions.yml`](examples/github-actions.yml) runs the
collector monthly with GitHub OIDC (no stored keys) and keeps the evidence zip
as a build artifact. [`examples/azure-pipelines.yml`](examples/azure-pipelines.yml)
does the same in Azure DevOps with an AWS service connection.

## Limits

- One account per run. Run it once per account, or loop over profiles.
- BK-02 only sees AWS Backup recovery points, not snapshots made another way.
- SU-03 lists the first 100 overdue Inspector findings and says when there
  are more.
- SU-05's list of deprecated Lambda runtimes is fixed in the code. Check the
  AWS Lambda runtimes page for changes.
- IAM Identity Center is looked for in the scanned regions only.
- The results show the account at the time of the run. Keep the zip and the
  manifest with the date for your audit trail.

## Development

```bash
pip install -e ".[dev]"
pytest --cov=aws_evidence_collector
ruff check . && ruff format --check .
python tools/make_sample.py   # rebuild docs/sample
```

To add a control, write a function in `src/aws_evidence_collector/controls/`
with the `@control` decorator, use `c.call(...)` for AWS data, add any new
operation to `allowlist.py` with its IAM action, and run
`python tools/make_policy.py` to update the IAM policy. The tests will tell you if something is missing.

## License

MIT. See [LICENSE](LICENSE).
