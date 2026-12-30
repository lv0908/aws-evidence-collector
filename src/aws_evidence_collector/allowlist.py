"""The only AWS API operations this tool is allowed to call.

Every call goes through :mod:`aws_evidence_collector.collector`, which refuses
anything not listed here. Each operation is mapped to the IAM action it needs,
and ``iam/evidence-collector-readonly.json`` is built from the same list, so the
code, the guard and the IAM policy can't drift apart (a test checks this).

Keys are boto3 service names, then boto3 operation names.
"""

from __future__ import annotations

ALLOWED_OPERATIONS: dict[str, dict[str, str]] = {
    "sts": {
        "get_caller_identity": "sts:GetCallerIdentity",
    },
    "ec2": {
        "describe_regions": "ec2:DescribeRegions",
        "describe_security_groups": "ec2:DescribeSecurityGroups",
        "describe_volumes": "ec2:DescribeVolumes",
        "get_ebs_encryption_by_default": "ec2:GetEbsEncryptionByDefault",
        "describe_instances": "ec2:DescribeInstances",
        "describe_vpcs": "ec2:DescribeVpcs",
        "describe_flow_logs": "ec2:DescribeFlowLogs",
    },
    "s3": {
        "list_buckets": "s3:ListAllMyBuckets",
        "get_bucket_location": "s3:GetBucketLocation",
        "get_public_access_block": "s3:GetBucketPublicAccessBlock",
        "get_bucket_encryption": "s3:GetEncryptionConfiguration",
        "get_bucket_policy": "s3:GetBucketPolicy",
        "get_bucket_versioning": "s3:GetBucketVersioning",
    },
    "s3control": {
        "get_public_access_block": "s3:GetAccountPublicAccessBlock",
    },
    "rds": {
        "describe_db_instances": "rds:DescribeDBInstances",
        "describe_db_clusters": "rds:DescribeDBClusters",
    },
    "iam": {
        "get_account_summary": "iam:GetAccountSummary",
        "get_credential_report": "iam:GetCredentialReport",
        "list_account_aliases": "iam:ListAccountAliases",
        "list_users": "iam:ListUsers",
        "get_login_profile": "iam:GetLoginProfile",
        "list_mfa_devices": "iam:ListMFADevices",
        "list_access_keys": "iam:ListAccessKeys",
        "get_access_key_last_used": "iam:GetAccessKeyLastUsed",
        "get_account_password_policy": "iam:GetAccountPasswordPolicy",
        "list_attached_user_policies": "iam:ListAttachedUserPolicies",
    },
    "sso-admin": {
        "list_instances": "sso:ListInstances",
    },
    "guardduty": {
        "list_detectors": "guardduty:ListDetectors",
        "get_detector": "guardduty:GetDetector",
    },
    "inspector2": {
        "batch_get_account_status": "inspector2:BatchGetAccountStatus",
        "list_finding_aggregations": "inspector2:ListFindingAggregations",
        "list_findings": "inspector2:ListFindings",
    },
    "ssm": {
        "describe_instance_information": "ssm:DescribeInstanceInformation",
        "list_resource_compliance_summaries": "ssm:ListResourceComplianceSummaries",
    },
    "lambda": {
        "list_functions": "lambda:ListFunctions",
    },
    "cloudtrail": {
        "describe_trails": "cloudtrail:DescribeTrails",
        "get_trail_status": "cloudtrail:GetTrailStatus",
    },
    "elbv2": {
        "describe_load_balancers": "elasticloadbalancing:DescribeLoadBalancers",
        "describe_load_balancer_attributes": "elasticloadbalancing:DescribeLoadBalancerAttributes",
    },
    "config": {
        "describe_configuration_recorders": "config:DescribeConfigurationRecorders",
        "describe_configuration_recorder_status": "config:DescribeConfigurationRecorderStatus",
    },
    "backup": {
        "list_backup_plans": "backup:ListBackupPlans",
        "list_protected_resources": "backup:ListProtectedResources",
    },
}

# Operations that are read-only in AWS terms but return secret values, user
# data or code. They must never be added to the allowlist; a test enforces it.
NEVER_ALLOWED: dict[str, set[str]] = {
    "secretsmanager": {"get_secret_value", "batch_get_secret_value"},
    "ssm": {
        "get_parameter",
        "get_parameters",
        "get_parameters_by_path",
        "get_parameter_history",
    },
    "s3": {"get_object", "get_object_torrent"},
    "ec2": {
        "get_password_data",
        "get_console_output",
        "get_console_screenshot",
        "describe_instance_attribute",
        "get_launch_template_data",
    },
    "lambda": {"get_function", "get_function_configuration"},
    "ecs": {"describe_task_definition"},
    "iam": {"generate_credential_report"},
    "kms": {"decrypt", "generate_data_key"},
}

READ_PREFIXES = ("describe_", "list_", "get_", "batch_get_")


def is_allowed(service: str, operation: str) -> bool:
    return operation in ALLOWED_OPERATIONS.get(service, {})


def iam_actions() -> list[str]:
    """All IAM actions the tool needs, sorted, for the IAM policy."""
    return sorted({a for ops in ALLOWED_OPERATIONS.values() for a in ops.values()})
