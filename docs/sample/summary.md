# AWS compliance evidence

- **Account:** 123456789012
- **Regions:** eu-west-1
- **Collected by:** arn:aws:sts::123456789012:user/moto
- **Started:** 2026-12-30T09:00:00Z
- **Finished:** 2026-12-30T09:00:00Z
- **Tool:** aws-evidence-collector 0.1.0
- **AWS calls made:** 38 (see [commands-run.log](commands-run.log))

**36 controls:** 4 pass, 25 fail, 3 info, 4 error.

> Controls are grouped under the five Cyber Essentials technical areas as a guide, plus logging and backups. This is not an official Cyber Essentials tool, and a PASS here is not a certification. Review the raw evidence before relying on a result.

## By area

| Area | Controls | Pass | Fail | Info | Error |
|---|---|---|---|---|---|
| Firewalls (Cyber Essentials) | 3 | 1 | 2 | 0 | 0 |
| Secure configuration (Cyber Essentials) | 8 | 0 | 8 | 0 | 0 |
| Security update management (Cyber Essentials) | 5 | 1 | 1 | 0 | 3 |
| User access control (Cyber Essentials) | 8 | 2 | 5 | 1 | 0 |
| Malware protection (Cyber Essentials) | 3 | 0 | 3 | 0 | 0 |
| Logging and monitoring (good practice) | 5 | 0 | 4 | 1 | 0 |
| Backup and recovery (good practice) | 4 | 0 | 2 | 1 | 1 |

## Controls

| ID | Area | Control | Status | Items (pass / fail / info / error) |
|---|---|---|---|---|
| [FW-01](controls/FW-01.md) | Firewalls | No admin or database ports open to the internet | **FAIL** | 1 / 1 / 0 / 0 |
| [FW-02](controls/FW-02.md) | Firewalls | Default security groups block all traffic | **FAIL** | 0 / 1 / 0 / 0 |
| [FW-03](controls/FW-03.md) | Firewalls | Other ports open to the internet are reviewed | **PASS** | 1 / 0 / 0 / 0 |
| [SC-01](controls/SC-01.md) | Secure configuration | S3 Block Public Access is on for the account | **FAIL** | 0 / 1 / 0 / 0 |
| [SC-02](controls/SC-02.md) | Secure configuration | S3 buckets block public access | **FAIL** | 0 / 1 / 0 / 0 |
| [SC-03](controls/SC-03.md) | Secure configuration | S3 buckets have default encryption | **FAIL** | 0 / 1 / 0 / 0 |
| [SC-04](controls/SC-04.md) | Secure configuration | S3 buckets refuse unencrypted (HTTP) requests | **FAIL** | 0 / 1 / 0 / 0 |
| [SC-05](controls/SC-05.md) | Secure configuration | EBS volumes are encrypted | **FAIL** | 0 / 3 / 0 / 0 |
| [SC-06](controls/SC-06.md) | Secure configuration | RDS storage is encrypted | **FAIL** | 0 / 1 / 0 / 0 |
| [SC-07](controls/SC-07.md) | Secure configuration | RDS instances are not publicly accessible | **FAIL** | 0 / 1 / 0 / 0 |
| [SC-08](controls/SC-08.md) | Secure configuration | EC2 instances require IMDSv2 | **FAIL** | 0 / 1 / 0 / 0 |
| [SU-01](controls/SU-01.md) | Security update management | EC2 instances are managed by Systems Manager | **ERROR** | 0 / 0 / 0 / 1 |
| [SU-02](controls/SU-02.md) | Security update management | Managed instances are patch compliant | **ERROR** | 0 / 0 / 0 / 1 |
| [SU-03](controls/SU-03.md) | Security update management | No critical or high vulnerabilities open longer than 14 days | **ERROR** | 0 / 0 / 0 / 1 |
| [SU-04](controls/SU-04.md) | Security update management | RDS minor version upgrades are automatic | **PASS** | 1 / 0 / 0 / 0 |
| [SU-05](controls/SU-05.md) | Security update management | Lambda functions use supported runtimes | **FAIL** | 0 / 1 / 0 / 0 |
| [UA-01](controls/UA-01.md) | User access control | Root user has MFA | **FAIL** | 0 / 1 / 0 / 0 |
| [UA-02](controls/UA-02.md) | User access control | Root user has no access keys | **PASS** | 1 / 0 / 0 / 0 |
| [UA-03](controls/UA-03.md) | User access control | Root user is not used day to day | **INFO** | 0 / 0 / 1 / 0 |
| [UA-04](controls/UA-04.md) | User access control | IAM users with a console password have MFA | **FAIL** | 0 / 1 / 0 / 0 |
| [UA-05](controls/UA-05.md) | User access control | IAM user access keys are rotated and in use | **FAIL** | 0 / 1 / 0 / 0 |
| [UA-06](controls/UA-06.md) | User access control | People sign in through IAM Identity Center | **PASS** | 1 / 0 / 1 / 0 |
| [UA-07](controls/UA-07.md) | User access control | Password policy meets the minimum length | **FAIL** | 0 / 1 / 0 / 0 |
| [UA-08](controls/UA-08.md) | User access control | No IAM user has admin rights attached directly | **FAIL** | 0 / 1 / 0 / 0 |
| [MP-01](controls/MP-01.md) | Malware protection | GuardDuty is on in every region | **FAIL** | 0 / 1 / 0 / 0 |
| [MP-02](controls/MP-02.md) | Malware protection | Malware scanning covers running workloads | **FAIL** | 0 / 1 / 0 / 0 |
| [MP-03](controls/MP-03.md) | Malware protection | Inspector scans EC2 instances and container images | **FAIL** | 0 / 1 / 0 / 0 |
| [LG-01](controls/LG-01.md) | Logging and monitoring | CloudTrail records all regions | **FAIL** | 0 / 1 / 0 / 0 |
| [LG-02](controls/LG-02.md) | Logging and monitoring | CloudTrail log files are validated and encrypted | **FAIL** | 0 / 1 / 0 / 0 |
| [LG-03](controls/LG-03.md) | Logging and monitoring | VPC flow logs are on | **FAIL** | 0 / 1 / 0 / 0 |
| [LG-04](controls/LG-04.md) | Logging and monitoring | Load balancer access logs are on | **INFO** | 0 / 0 / 1 / 0 |
| [LG-05](controls/LG-05.md) | Logging and monitoring | AWS Config is recording | **FAIL** | 0 / 1 / 0 / 0 |
| [BK-01](controls/BK-01.md) | Backup and recovery | AWS Backup plans exist where there is data | **FAIL** | 0 / 1 / 0 / 0 |
| [BK-02](controls/BK-02.md) | Backup and recovery | Databases and instances have an AWS Backup recovery point | **ERROR** | 0 / 0 / 0 / 1 |
| [BK-03](controls/BK-03.md) | Backup and recovery | RDS automated backups are kept at least 7 days | **FAIL** | 0 / 1 / 0 / 0 |
| [BK-04](controls/BK-04.md) | Backup and recovery | S3 versioning is reviewed | **INFO** | 0 / 0 / 1 / 0 |

## Failed items

| Control | Region | Resource | Detail |
|---|---|---|---|
| FW-01 | eu-west-1 | sg-b97dd5048a6821557 (admin) | RDP (3389) open to 0.0.0.0/0 |
| FW-02 | eu-west-1 | sg-ea82b9c05d8bb0385 (default, vpc-1ceb1b3052ff8c8a1) | 0 inbound and 1 outbound rule(s) |
| SC-01 | global | account 123456789012 | account-level Block Public Access is not set |
| SC-02 | eu-west-1 | aec-demo-data | no Block Public Access settings on the bucket or account |
| SC-03 | eu-west-1 | aec-demo-data | no default encryption |
| SC-04 | eu-west-1 | aec-demo-data | no bucket policy, so HTTP requests are not refused |
| SC-05 | eu-west-1 | EBS encryption by default | off |
| SC-05 | eu-west-1 | vol-ddf108e94af0c5cc5 | unencrypted 8 GiB volume, not attached |
| SC-05 | eu-west-1 | vol-5b587dfdf1d6355ae | unencrypted 8 GiB volume, attached to i-c3f784f999390d2a9 |
| SC-06 | eu-west-1 | instance demo-db | not encrypted |
| SC-07 | eu-west-1 | instance demo-db | PubliclyAccessible is true |
| SC-08 | eu-west-1 | i-c3f784f999390d2a9 | HttpTokens is optional (IMDSv1 allowed) |
| SU-05 | eu-west-1 | legacy | deprecated runtime python3.8 |
| UA-01 | global | root user | MFA is off |
| UA-04 | global | user alice | console password without MFA |
| UA-05 | global | user alice key AKIA...OUK6 | never used |
| UA-07 | global | password policy | no policy set, 1 console user(s) |
| UA-08 | global | user alice | attached: AdministratorAccess |
| MP-01 | eu-west-1 | GuardDuty | no detector |
| MP-02 | eu-west-1 | GuardDuty features | 1 running instance(s), but no malware scanning feature is enabled |
| MP-03 | eu-west-1 | Inspector | not activated for this account |
| LG-01 | global | CloudTrail | no multi-region trail is logging |
| LG-02 | global | CloudTrail | no trails |
| LG-03 | eu-west-1 | vpc-1ceb1b3052ff8c8a1 (default) | no active flow log |
| LG-05 | eu-west-1 | AWS Config | no configuration recorder |
| BK-01 | eu-west-1 | AWS Backup | no backup plans, but the region has RDS or EBS data |
| BK-03 | eu-west-1 | instance demo-db | retention 0 day(s), deletion protection off |

## Errors (evidence could not be collected)

| Control | Region | Call | Error |
|---|---|---|---|
| SU-01 | eu-west-1 | ssm:describe_instance_information | NotImplementedError: The describe_instance_information action has not been implemented |
| SU-02 | eu-west-1 | ssm:list_resource_compliance_summaries | NotImplementedError: The list_resource_compliance_summaries action has not been implemented |
| SU-03 | eu-west-1 | inspector2:list_finding_aggregations | 404: Not yet implemented |
| BK-02 | eu-west-1 | backup:list_protected_resources | 404: Not yet implemented |
