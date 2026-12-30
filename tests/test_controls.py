import json
from datetime import datetime, timedelta, timezone

import pytest

from aws_evidence_collector.controls import all_controls, get_control
from aws_evidence_collector.models import Status
from aws_evidence_collector.runner import run_control
from tests.conftest import ACCOUNT, client_error

NOW = datetime.now(timezone.utc)


def run(make_collector, control_id, responses, regions=None):
    c = make_collector(responses, regions)
    result = run_control(c, get_control(control_id))
    assert result.error is None, result.error
    return result


def statuses(result):
    return [(i.status, i.resource) for i in result.items]


def sg(group_id, name="app", ingress=(), egress=(), vpc="vpc-1"):
    return {
        "GroupId": group_id,
        "GroupName": name,
        "VpcId": vpc,
        "IpPermissions": list(ingress),
        "IpPermissionsEgress": list(egress),
    }


def rule(port, cidr="0.0.0.0/0", proto="tcp", to=None):
    r = {"IpProtocol": proto, "IpRanges": [{"CidrIp": cidr}], "Ipv6Ranges": []}
    if proto != "-1":
        r.update(FromPort=port, ToPort=to or port)
    return r


# ---- every control is safe to run against an empty account ----


@pytest.mark.parametrize("control", all_controls(), ids=lambda c: c.id)
def test_every_control_runs_on_an_empty_account(make_collector, control):
    result = run_control(make_collector(), control)
    assert result.error is None
    assert result.items, "a control must always say something"


@pytest.mark.parametrize("control", all_controls(), ids=lambda c: c.id)
def test_access_denied_becomes_error_not_crash(make_collector, control):
    denied = client_error("AccessDenied", "not allowed")
    responses = {
        (svc, op): denied
        for svc, op in [
            ("ec2", "describe_security_groups"),
            ("s3", "list_buckets"),
            ("ec2", "describe_instances"),
            ("iam", "get_account_summary"),
            ("iam", "list_users"),
            ("guardduty", "list_detectors"),
            ("inspector2", "batch_get_account_status"),
            ("inspector2", "list_finding_aggregations"),
            ("ssm", "list_resource_compliance_summaries"),
            ("lambda", "list_functions"),
            ("cloudtrail", "describe_trails"),
            ("ec2", "describe_vpcs"),
            ("elbv2", "describe_load_balancers"),
            ("config", "describe_configuration_recorders"),
            ("backup", "list_backup_plans"),
            ("backup", "list_protected_resources"),
            ("rds", "describe_db_instances"),
            ("rds", "describe_db_clusters"),
            ("ec2", "get_ebs_encryption_by_default"),
            ("iam", "get_credential_report"),
            ("sso-admin", "list_instances"),
            ("s3control", "get_public_access_block"),
        ]
    }
    result = run_control(make_collector(responses), control)
    assert result.status in (Status.ERROR, Status.FAIL, Status.INFO, Status.PASS)
    assert any(i.status is Status.ERROR for i in result.items) or result.error, control.id


# ---- firewalls ----


def test_fw01_admin_ports(make_collector):
    groups = [
        sg("sg-ssh", ingress=[rule(22)]),
        sg("sg-all", ingress=[rule(None, proto="-1")]),
        sg("sg-range", ingress=[rule(3000, to=4000)]),
        sg("sg-private", ingress=[rule(22, cidr="10.0.0.0/8")]),
        sg("sg-web", ingress=[rule(443)]),
    ]
    r = run(make_collector, "FW-01", {("ec2", "describe_security_groups"): {"SecurityGroups": groups}})
    got = dict((res.split()[0], st) for st, res in statuses(r))
    assert got == {
        "sg-ssh": Status.FAIL,
        "sg-all": Status.FAIL,
        "sg-range": Status.FAIL,
        "sg-private": Status.PASS,
        "sg-web": Status.PASS,
    }
    assert "MySQL (3306)" in next(i.detail for i in r.items if i.resource.startswith("sg-range"))


def test_fw01_ipv6(make_collector):
    group = sg(
        "sg-v6",
        ingress=[
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [],
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
    )
    r = run(make_collector, "FW-01", {("ec2", "describe_security_groups"): {"SecurityGroups": [group]}})
    assert r.status is Status.FAIL and "RDP" in r.items[0].detail


def test_fw02_default_group(make_collector):
    groups = [
        sg("sg-d1", name="default", ingress=[{"IpProtocol": "-1", "UserIdGroupPairs": [{}]}]),
        sg("sg-d2", name="default", vpc="vpc-2"),
        sg("sg-x", ingress=[rule(22)]),
    ]
    r = run(make_collector, "FW-02", {("ec2", "describe_security_groups"): {"SecurityGroups": groups}})
    assert [s for s, _ in statuses(r)] == [Status.FAIL, Status.PASS]


def test_fw03_other_ports(make_collector):
    groups = [
        sg("sg-web", ingress=[rule(80), rule(443)]),
        sg("sg-app", ingress=[rule(8080)]),
        sg("sg-ssh", ingress=[rule(22)]),
    ]
    r = run(make_collector, "FW-03", {("ec2", "describe_security_groups"): {"SecurityGroups": groups}})
    got = {res.split()[0]: st for st, res in statuses(r)}
    assert got == {"sg-web": Status.INFO, "sg-app": Status.FAIL}  # sg-ssh is FW-01's job


# ---- secure configuration ----

PAB_ON = {
    "PublicAccessBlockConfiguration": dict.fromkeys(
        ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"], True
    )
}
BUCKETS = {
    ("s3", "list_buckets"): {
        "Buckets": [
            {"Name": "logs", "BucketRegion": "eu-west-1"},
            {"Name": "old", "BucketRegion": "us-east-1"},
        ]
    }
}


def test_sc01_account_block(make_collector):
    assert (
        run(make_collector, "SC-01", {("s3control", "get_public_access_block"): PAB_ON}).status is Status.PASS
    )
    missing = client_error("NoSuchPublicAccessBlockConfiguration")
    assert (
        run(make_collector, "SC-01", {("s3control", "get_public_access_block"): missing}).status
        is Status.FAIL
    )
    partial = {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}
    r = run(make_collector, "SC-01", {("s3control", "get_public_access_block"): partial})
    assert r.status is Status.FAIL and "RestrictPublicBuckets" in r.items[0].detail


def test_sc02_bucket_block_uses_account_setting(make_collector):
    missing = client_error("NoSuchPublicAccessBlockConfiguration")
    r = run(
        make_collector,
        "SC-02",
        {
            **BUCKETS,
            ("s3control", "get_public_access_block"): PAB_ON,
            ("s3", "get_public_access_block"): missing,
        },
    )
    assert r.status is Status.PASS and "account-level" in r.items[0].detail
    r = run(
        make_collector,
        "SC-02",
        {
            **BUCKETS,
            ("s3control", "get_public_access_block"): missing,
            ("s3", "get_public_access_block", "eu-west-1"): PAB_ON,
            ("s3", "get_public_access_block", "us-east-1"): missing,
        },
    )
    assert statuses(r) == [(Status.PASS, "logs"), (Status.FAIL, "old")]


def test_sc02_reads_each_bucket_in_its_region(make_collector):
    c = make_collector({**BUCKETS, ("s3control", "get_public_access_block"): PAB_ON})
    run_control(c, get_control("SC-02"))
    regions = {
        (params.get("Bucket"), region)
        for svc, region, op, params in c.factory.log
        if op == "get_public_access_block" and svc == "s3"
    }
    assert regions == {("logs", "eu-west-1"), ("old", "us-east-1")}


def test_sc02_bucket_location_fallback(make_collector):
    responses = {
        ("s3", "list_buckets"): {"Buckets": [{"Name": "a"}, {"Name": "b"}]},
        ("s3", "get_bucket_location"): lambda region, Bucket: {
            "LocationConstraint": "EU" if Bucket == "a" else None
        },
        ("s3control", "get_public_access_block"): PAB_ON,
    }
    r = run(make_collector, "SC-02", responses)
    assert [(i.resource, i.region) for i in r.items] == [("a", "eu-west-1"), ("b", "us-east-1")]


def test_sc03_encryption(make_collector):
    enc = {
        "ServerSideEncryptionConfiguration": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]
        }
    }
    r = run(
        make_collector,
        "SC-03",
        {
            **BUCKETS,
            ("s3", "get_bucket_encryption", "eu-west-1"): enc,
            ("s3", "get_bucket_encryption", "us-east-1"): client_error(
                "ServerSideEncryptionConfigurationNotFoundError"
            ),
        },
    )
    assert statuses(r) == [(Status.PASS, "logs"), (Status.FAIL, "old")]
    assert "aws:kms" in r.items[0].detail


def test_sc04_tls_only(make_collector):
    policy = {
        "Statement": [
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ]
    }
    other = {"Statement": {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}}
    r = run(
        make_collector,
        "SC-04",
        {
            **BUCKETS,
            ("s3", "get_bucket_policy", "eu-west-1"): {"Policy": json.dumps(policy)},
            ("s3", "get_bucket_policy", "us-east-1"): {"Policy": json.dumps(other)},
        },
    )
    assert statuses(r) == [(Status.PASS, "logs"), (Status.FAIL, "old")]
    r = run(
        make_collector, "SC-04", {**BUCKETS, ("s3", "get_bucket_policy"): client_error("NoSuchBucketPolicy")}
    )
    assert r.status is Status.FAIL


def test_sc05_ebs(make_collector):
    vols = {
        "Volumes": [
            {"VolumeId": "vol-1", "Encrypted": True, "Size": 8},
            {"VolumeId": "vol-2", "Encrypted": False, "Size": 20, "Attachments": [{"InstanceId": "i-1"}]},
        ]
    }
    r = run(
        make_collector,
        "SC-05",
        {
            ("ec2", "get_ebs_encryption_by_default"): {"EbsEncryptionByDefault": True},
            ("ec2", "describe_volumes"): vols,
        },
    )
    assert statuses(r) == [(Status.PASS, "EBS encryption by default"), (Status.FAIL, "vol-2")]
    assert "i-1" in r.items[1].detail


def test_sc05_runs_per_region(make_collector):
    r = run(
        make_collector,
        "SC-05",
        {("ec2", "get_ebs_encryption_by_default", "eu-west-2"): {"EbsEncryptionByDefault": True}},
        regions=["eu-west-1", "eu-west-2"],
    )
    assert [(i.region, i.status) for i in r.items] == [("eu-west-1", Status.FAIL), ("eu-west-2", Status.PASS)]


RDS = {
    ("rds", "describe_db_instances"): {
        "DBInstances": [
            {
                "DBInstanceIdentifier": "app",
                "StorageEncrypted": False,
                "PubliclyAccessible": True,
                "AutoMinorVersionUpgrade": False,
                "Engine": "postgres",
                "EngineVersion": "16.4",
                "BackupRetentionPeriod": 1,
                "DBInstanceArn": "arn:aws:rds:eu-west-1:123456789012:db:app",
            },
            {
                "DBInstanceIdentifier": "aurora-1",
                "DBClusterIdentifier": "aurora",
                "StorageEncrypted": True,
                "PubliclyAccessible": False,
                "AutoMinorVersionUpgrade": True,
                "Engine": "aurora-mysql",
            },
        ]
    },
    ("rds", "describe_db_clusters"): {
        "DBClusters": [
            {
                "DBClusterIdentifier": "aurora",
                "StorageEncrypted": True,
                "BackupRetentionPeriod": 14,
                "DeletionProtection": True,
                "DBClusterArn": "arn:aws:rds:eu-west-1:123456789012:cluster:aurora",
            }
        ]
    },
}


def test_rds_controls(make_collector):
    assert statuses(run(make_collector, "SC-06", RDS)) == [
        (Status.PASS, "cluster aurora"),
        (Status.FAIL, "instance app"),
    ]
    assert statuses(run(make_collector, "SC-07", RDS)) == [
        (Status.FAIL, "instance app"),
        (Status.PASS, "instance aurora-1"),
    ]
    assert [s for s, _ in statuses(run(make_collector, "SU-04", RDS))] == [Status.FAIL, Status.PASS]
    bk3 = run(make_collector, "BK-03", RDS)
    assert statuses(bk3) == [(Status.PASS, "cluster aurora"), (Status.FAIL, "instance app")]
    assert "deletion protection on" in bk3.items[0].detail


INSTANCES = {
    ("ec2", "describe_instances"): {
        "Reservations": [
            {
                "Instances": [
                    {
                        "InstanceId": "i-1",
                        "State": {"Name": "running"},
                        "MetadataOptions": {"HttpTokens": "required"},
                        "Tags": [{"Key": "Name", "Value": "web"}],
                    },
                    {
                        "InstanceId": "i-2",
                        "State": {"Name": "running"},
                        "MetadataOptions": {"HttpTokens": "optional"},
                    },
                    {
                        "InstanceId": "i-3",
                        "State": {"Name": "stopped"},
                        "MetadataOptions": {"HttpTokens": "optional"},
                    },
                ]
            }
        ]
    }
}


def test_sc08_imdsv2(make_collector):
    r = run(make_collector, "SC-08", INSTANCES)
    assert statuses(r) == [(Status.PASS, "i-1 (web)"), (Status.FAIL, "i-2")]


# ---- user access ----


def test_root_controls(make_collector):
    good = {
        ("iam", "get_account_summary"): {
            "SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}
        }
    }
    bad = {
        ("iam", "get_account_summary"): {
            "SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}
        }
    }
    assert run(make_collector, "UA-01", good).status is Status.PASS
    assert run(make_collector, "UA-01", bad).status is Status.FAIL
    assert run(make_collector, "UA-02", good).status is Status.PASS
    assert run(make_collector, "UA-02", bad).status is Status.FAIL


def report(*rows):
    header = "user,arn,password_last_used,access_key_1_last_used_date,access_key_2_last_used_date"
    return {"Content": "\n".join([header, *rows]) + "\n", "ReportFormat": "text/csv"}


def test_ua03_root_usage(make_collector):
    recent = (NOW - timedelta(days=3)).isoformat()
    old = (NOW - timedelta(days=400)).isoformat()
    r = run(
        make_collector,
        "UA-03",
        {("iam", "get_credential_report"): report(f"<root_account>,arn,{recent},N/A,N/A")},
    )
    assert r.status is Status.INFO and "3 day(s) ago" in r.items[0].detail
    r = run(
        make_collector,
        "UA-03",
        {("iam", "get_credential_report"): report(f"<root_account>,arn,{old},N/A,N/A")},
    )
    assert r.status is Status.PASS
    r = run(make_collector, "UA-03", {("iam", "get_credential_report"): client_error("ReportNotPresent")})
    assert r.status is Status.INFO and "generate-credential-report" in r.items[0].detail


USERS = {
    ("iam", "list_users"): {"Users": [{"UserName": "alice"}, {"UserName": "bob"}, {"UserName": "ci"}]},
    ("iam", "get_login_profile"): lambda region, UserName: (
        {"LoginProfile": {}} if UserName in ("alice", "bob") else client_error("NoSuchEntity")
    ),
    ("iam", "list_mfa_devices"): lambda region, UserName: {
        "MFADevices": [{"SerialNumber": "x"}] if UserName == "alice" else []
    },
}


def test_ua04_console_mfa(make_collector):
    r = run(make_collector, "UA-04", USERS)
    assert statuses(r) == [(Status.PASS, "user alice"), (Status.FAIL, "user bob")]


def test_ua05_access_keys(make_collector):
    keys = {
        "ci": [
            {
                "AccessKeyId": "AKIAOLDKEY0000000001",
                "Status": "Active",
                "CreateDate": NOW - timedelta(days=200),
            },
            {
                "AccessKeyId": "AKIANEWKEY0000000002",
                "Status": "Active",
                "CreateDate": NOW - timedelta(days=5),
            },
            {
                "AccessKeyId": "AKIAOFFKEY0000000003",
                "Status": "Inactive",
                "CreateDate": NOW - timedelta(days=900),
            },
        ],
    }
    responses = {
        **USERS,
        ("iam", "list_access_keys"): lambda region, UserName: {"AccessKeyMetadata": keys.get(UserName, [])},
        ("iam", "get_access_key_last_used"): lambda region, AccessKeyId: {
            "AccessKeyLastUsed": ({"LastUsedDate": NOW - timedelta(days=1)} if "NEW" in AccessKeyId else {})
        },
    }
    r = run(make_collector, "UA-05", responses)
    assert [i.status for i in r.items] == [Status.FAIL, Status.INFO]
    assert "200 days old" in r.items[0].detail and "never used" in r.items[0].detail
    assert "AKIAOLDKEY" not in str(r.to_dict())  # key IDs are masked
    assert run(make_collector, "UA-05", {}).status is Status.PASS


def test_ua06_identity_center(make_collector):
    r = run(
        make_collector,
        "UA-06",
        {("sso-admin", "list_instances", "eu-west-2"): {"Instances": [{"InstanceArn": "arn:sso"}]}},
        regions=["eu-west-1", "eu-west-2"],
    )
    assert r.status is Status.PASS
    assert run(make_collector, "UA-06", {}).status is Status.INFO


def test_ua07_password_policy(make_collector):
    weak = {**USERS, ("iam", "get_account_password_policy"): {"PasswordPolicy": {"MinimumPasswordLength": 8}}}
    strong = {
        **USERS,
        ("iam", "get_account_password_policy"): {"PasswordPolicy": {"MinimumPasswordLength": 14}},
    }
    none = {**USERS, ("iam", "get_account_password_policy"): client_error("NoSuchEntity")}
    assert run(make_collector, "UA-07", weak).status is Status.FAIL
    assert run(make_collector, "UA-07", strong).status is Status.PASS
    assert run(make_collector, "UA-07", none).status is Status.FAIL
    assert run(make_collector, "UA-07", {}).status is Status.INFO


def test_ua08_direct_admin(make_collector):
    responses = {
        **USERS,
        ("iam", "list_attached_user_policies"): lambda region, UserName: {
            "AttachedPolicies": (
                [{"PolicyName": "AdministratorAccess"}]
                if UserName == "bob"
                else [{"PolicyName": "ReadOnlyAccess"}]
            )
        },
    }
    r = run(make_collector, "UA-08", responses)
    assert [s for s, _ in statuses(r)] == [Status.PASS, Status.FAIL, Status.PASS]


# ---- malware ----


def detector(status="ENABLED", features=()):
    return {"Status": status, "Features": [{"Name": n, "Status": s} for n, s in features]}


def test_mp01_guardduty(make_collector):
    on = {("guardduty", "list_detectors"): {"DetectorIds": ["d1"]}, ("guardduty", "get_detector"): detector()}
    assert run(make_collector, "MP-01", on).status is Status.PASS
    assert run(make_collector, "MP-01", {}).status is Status.FAIL
    off = {**on, ("guardduty", "get_detector"): detector("DISABLED")}
    assert run(make_collector, "MP-01", off).status is Status.FAIL


def test_mp02_malware_scanning(make_collector):
    base = {**INSTANCES, ("guardduty", "list_detectors"): {"DetectorIds": ["d1"]}}
    on = {**base, ("guardduty", "get_detector"): detector(features=[("EBS_MALWARE_PROTECTION", "ENABLED")])}
    off = {**base, ("guardduty", "get_detector"): detector(features=[("EBS_MALWARE_PROTECTION", "DISABLED")])}
    assert run(make_collector, "MP-02", on).status is Status.PASS
    assert run(make_collector, "MP-02", off).status is Status.FAIL
    assert (
        run(make_collector, "MP-02", {("guardduty", "list_detectors"): {"DetectorIds": []}}).status
        is Status.INFO
    )


def test_mp03_inspector(make_collector):
    status = {
        "accounts": [
            {
                "accountId": ACCOUNT,
                "resourceState": {
                    "ec2": {"status": "ENABLED"},
                    "ecr": {"status": "DISABLED"},
                    "lambda": {"status": "ENABLED"},
                },
            }
        ]
    }
    r = run(make_collector, "MP-03", {("inspector2", "batch_get_account_status"): status})
    assert statuses(r) == [
        (Status.PASS, "Inspector ec2"),
        (Status.FAIL, "Inspector ecr"),
        (Status.INFO, "Inspector lambda"),
    ]


# ---- security updates ----


def test_su01_ssm_managed(make_collector):
    responses = {
        **INSTANCES,
        ("ssm", "describe_instance_information"): {
            "InstanceInformationList": [{"InstanceId": "i-1", "PingStatus": "Online"}]
        },
    }
    r = run(make_collector, "SU-01", responses)
    assert statuses(r) == [(Status.PASS, "i-1 (web)"), (Status.FAIL, "i-2")]


def test_su02_patch_compliance(make_collector):
    data = {
        "ResourceComplianceSummaryItems": [
            {"ResourceId": "i-1", "Status": "COMPLIANT"},
            {
                "ResourceId": "i-2",
                "Status": "NON_COMPLIANT",
                "NonCompliantSummary": {"SeveritySummary": {"CriticalCount": 2, "HighCount": 0}},
            },
        ]
    }
    c = make_collector({("ssm", "list_resource_compliance_summaries"): data})
    r = run_control(c, get_control("SU-02"))
    assert statuses(r) == [(Status.PASS, "i-1"), (Status.FAIL, "i-2")]
    assert "critical 2" in r.items[1].detail
    params = next(p for _, _, op, p in c.factory.log if op == "list_resource_compliance_summaries")
    assert params["Filters"][0]["Values"] == ["Patch"]


def test_su03_overdue_findings(make_collector):
    agg = {"responses": [{"accountAggregation": {"severityCounts": {"critical": 1, "high": 3, "medium": 9}}}]}
    findings = {
        "findings": [
            {"severity": "CRITICAL", "title": "CVE-2026-0001 openssl", "resources": [{"id": "i-1"}]},
            {"severity": "HIGH", "title": "CVE-2026-0002 curl", "resources": [{"id": "i-1"}]},
        ]
    }
    c = make_collector(
        {("inspector2", "list_finding_aggregations"): agg, ("inspector2", "list_findings"): findings}
    )
    r = run_control(c, get_control("SU-03"))
    assert statuses(r) == [(Status.INFO, "Inspector totals"), (Status.FAIL, "i-1")]
    assert "2 finding(s)" in r.items[1].detail
    params = next(p for _, _, op, p in c.factory.log if op == "list_findings")
    cutoff = datetime.fromisoformat(params["filterCriteria"]["firstObservedAt"][0]["endInclusive"])
    assert 14 <= (NOW - cutoff).days <= 15
    assert run(make_collector, "SU-03", {}).status is Status.PASS


def test_su05_lambda_runtimes(make_collector):
    fns = {
        "Functions": [
            {"FunctionName": "old", "Runtime": "python3.8"},
            {"FunctionName": "new", "Runtime": "python3.13"},
            {"FunctionName": "img", "PackageType": "Image"},
        ]
    }
    r = run(make_collector, "SU-05", {("lambda", "list_functions"): fns})
    assert statuses(r) == [(Status.FAIL, "old"), (Status.PASS, "new"), (Status.INFO, "img")]


# ---- logging ----

TRAILS = {
    ("cloudtrail", "describe_trails"): {
        "trailList": [
            {
                "Name": "main",
                "TrailARN": "arn:trail/main",
                "HomeRegion": "us-east-1",
                "IsMultiRegionTrail": True,
                "LogFileValidationEnabled": True,
                "KmsKeyId": "arn:kms",
                "S3BucketName": "trail-logs",
            },
            {
                "Name": "old",
                "TrailARN": "arn:trail/old",
                "HomeRegion": "eu-west-1",
                "IsMultiRegionTrail": False,
                "LogFileValidationEnabled": False,
                "S3BucketName": "old-logs",
            },
        ]
    },
    ("cloudtrail", "get_trail_status"): lambda region, Name: {"IsLogging": Name.endswith("main")},
}


def test_lg01_cloudtrail(make_collector):
    c = make_collector(TRAILS)
    r = run_control(c, get_control("LG-01"))
    assert statuses(r) == [(Status.PASS, "trail main"), (Status.FAIL, "trail old")]
    status_regions = [region for _, region, op, _ in c.factory.log if op == "get_trail_status"]
    assert status_regions == ["us-east-1", "eu-west-1"]  # each trail read in its home region
    assert run(make_collector, "LG-01", {}).status is Status.FAIL


def test_lg02_validation(make_collector):
    r = run(make_collector, "LG-02", TRAILS)
    assert statuses(r) == [(Status.PASS, "trail main"), (Status.FAIL, "trail old")]
    assert "SSE-KMS" in r.items[0].detail


def test_lg03_flow_logs(make_collector):
    responses = {
        ("ec2", "describe_vpcs"): {"Vpcs": [{"VpcId": "vpc-1"}, {"VpcId": "vpc-2", "IsDefault": True}]},
        ("ec2", "describe_flow_logs"): {
            "FlowLogs": [
                {
                    "ResourceId": "vpc-1",
                    "FlowLogStatus": "ACTIVE",
                    "TrafficType": "ALL",
                    "LogDestinationType": "s3",
                }
            ]
        },
    }
    r = run(make_collector, "LG-03", responses)
    assert statuses(r) == [(Status.PASS, "vpc-1"), (Status.FAIL, "vpc-2 (default)")]


def test_lg04_lb_logs(make_collector):
    responses = {
        ("elbv2", "describe_load_balancers"): {
            "LoadBalancers": [
                {"LoadBalancerArn": "arn:a", "LoadBalancerName": "a", "Type": "application"},
                {"LoadBalancerArn": "arn:b", "LoadBalancerName": "b", "Type": "network"},
                {"LoadBalancerArn": "arn:g", "LoadBalancerName": "g", "Type": "gateway"},
            ]
        },
        ("elbv2", "describe_load_balancer_attributes"): lambda region, LoadBalancerArn: {
            "Attributes": [
                {"Key": "access_logs.s3.enabled", "Value": "true" if LoadBalancerArn == "arn:a" else "false"},
                {"Key": "access_logs.s3.bucket", "Value": "lb-logs"},
            ]
        },
    }
    r = run(make_collector, "LG-04", responses)
    assert statuses(r) == [(Status.PASS, "application a"), (Status.FAIL, "network b")]


def test_lg05_config(make_collector):
    on = {
        ("config", "describe_configuration_recorders"): {"ConfigurationRecorders": [{"name": "default"}]},
        ("config", "describe_configuration_recorder_status"): {
            "ConfigurationRecordersStatus": [{"name": "default", "recording": True, "lastStatus": "SUCCESS"}]
        },
    }
    assert run(make_collector, "LG-05", on).status is Status.PASS
    assert run(make_collector, "LG-05", {}).status is Status.FAIL


# ---- backups ----


def test_bk01_plans(make_collector):
    assert (
        run(
            make_collector,
            "BK-01",
            {("backup", "list_backup_plans"): {"BackupPlansList": [{"BackupPlanName": "daily"}]}},
        ).status
        is Status.PASS
    )
    assert run(make_collector, "BK-01", RDS).status is Status.FAIL
    assert run(make_collector, "BK-01", {}).status is Status.INFO


def test_bk02_coverage(make_collector):
    protected = {
        "Results": [
            {"ResourceArn": "arn:aws:rds:eu-west-1:123456789012:cluster:aurora"},
            {"ResourceArn": "arn:aws:ec2:eu-west-1:123456789012:instance/i-1"},
        ]
    }
    r = run(make_collector, "BK-02", {**RDS, **INSTANCES, ("backup", "list_protected_resources"): protected})
    assert statuses(r) == [
        (Status.PASS, "cluster aurora"),
        (Status.FAIL, "instance app"),
        (Status.PASS, "i-1 (web)"),
        (Status.FAIL, "i-2"),
    ]


def test_bk04_versioning(make_collector):
    r = run(
        make_collector,
        "BK-04",
        {
            **BUCKETS,
            ("s3", "get_bucket_versioning", "eu-west-1"): {"Status": "Enabled"},
            ("s3", "get_bucket_versioning", "us-east-1"): {"Status": "Suspended"},
        },
    )
    assert statuses(r) == [(Status.PASS, "logs"), (Status.INFO, "old")]
