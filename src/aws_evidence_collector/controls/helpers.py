"""Small shared lookups. Results are cached on the collector so several
controls can use the same data without calling AWS twice."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from aws_evidence_collector.collector import AwsCallError, Collector

_MISSING = {
    "NoSuchPublicAccessBlockConfiguration",
    "ServerSideEncryptionConfigurationNotFoundError",
    "NoSuchBucketPolicy",
    "NoSuchEntity",
    "NoSuchEntityException",
}


def is_missing(exc: AwsCallError) -> bool:
    """True when the error just means 'this setting is not configured'."""
    return exc.code in _MISSING


def parse_time(value: Any) -> datetime | None:
    if value is None or value in ("", "N/A", "no_information", "not_supported"):
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def days_since(value: Any, now: datetime | None = None) -> int | None:
    dt = parse_time(value)
    if dt is None:
        return None
    now = now or datetime.now(timezone.utc)
    return (now - dt).days


def instances(c: Collector, region: str, running_only: bool = True) -> list[dict]:
    data = c.call("ec2", "describe_instances", region=region, paginate=True)
    found = [i for r in data.get("Reservations", []) for i in r.get("Instances", [])]
    if running_only:
        found = [i for i in found if i.get("State", {}).get("Name") == "running"]
    return found


def instance_name(instance: dict) -> str:
    for tag in instance.get("Tags") or []:
        if tag.get("Key") == "Name":
            return f"{instance['InstanceId']} ({tag.get('Value')})"
    return instance["InstanceId"]


def db_instances(c: Collector, region: str) -> list[dict]:
    return c.call("rds", "describe_db_instances", region=region, paginate=True).get("DBInstances", [])


def db_clusters(c: Collector, region: str) -> list[dict]:
    return c.call("rds", "describe_db_clusters", region=region, paginate=True).get("DBClusters", [])


def buckets(c: Collector) -> list[dict]:
    """Buckets with their region. Buckets outside the scanned regions are kept;
    bucket settings are read from the bucket's own region."""
    if "buckets" not in c.memo:
        data = c.call("s3", "list_buckets", region="us-east-1")
        found = []
        for bucket in data.get("Buckets", []):
            name = bucket["Name"]
            region = bucket.get("BucketRegion")
            if not region:
                try:
                    loc = c.call("s3", "get_bucket_location", region="us-east-1", Bucket=name)
                    constraint = loc.get("LocationConstraint")
                    region = {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(
                        constraint, constraint
                    )
                except AwsCallError:
                    region = "us-east-1"
            found.append({"Name": name, "Region": region})
        c.memo["buckets"] = found
    return c.memo["buckets"]


def account_public_access_block(c: Collector) -> dict | None:
    """The account-level S3 Block Public Access settings, or None if not set."""
    if "account_pab" not in c.memo:
        try:
            data = c.call("s3control", "get_public_access_block", region="us-east-1", AccountId=c.account_id)
            c.memo["account_pab"] = data.get("PublicAccessBlockConfiguration") or {}
        except AwsCallError as exc:
            if not is_missing(exc):
                raise
            c.memo["account_pab"] = None
    return c.memo["account_pab"]


PAB_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def all_blocked(config: dict | None) -> bool:
    return bool(config) and all(config.get(flag) for flag in PAB_FLAGS)


def iam_users(c: Collector) -> list[dict]:
    return c.call("iam", "list_users", paginate=True).get("Users", [])


def account_summary(c: Collector) -> dict:
    return c.call("iam", "get_account_summary").get("SummaryMap", {})


def has_console_password(c: Collector, user_name: str) -> bool:
    try:
        c.call("iam", "get_login_profile", UserName=user_name)
        return True
    except AwsCallError as exc:
        if is_missing(exc):
            return False
        raise


def mfa_devices(c: Collector, user_name: str) -> list[dict]:
    return c.call("iam", "list_mfa_devices", UserName=user_name, paginate=True).get("MFADevices", [])


def mask_key(key_id: str) -> str:
    return f"{key_id[:4]}...{key_id[-4:]}" if len(key_id) > 8 else key_id


def inspector_status(c: Collector, region: str) -> dict:
    """Inspector resource scan states for this account in a region,
    e.g. {"ec2": "ENABLED", "ecr": "DISABLED", "lambda": "DISABLED"}."""
    data = c.call("inspector2", "batch_get_account_status", region=region, accountIds=[c.account_id])
    for account in data.get("accounts", []):
        state = account.get("resourceState", {})
        return {k: v.get("status", "UNKNOWN") for k, v in state.items() if isinstance(v, dict)}
    return {}
