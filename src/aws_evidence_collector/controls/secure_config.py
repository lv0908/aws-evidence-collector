"""Secure configuration: public access, encryption at rest, instance settings."""

from __future__ import annotations

import json

from aws_evidence_collector.collector import AwsCallError, Collector, error_item
from aws_evidence_collector.controls import helpers as h
from aws_evidence_collector.controls.registry import control
from aws_evidence_collector.models import SECURE_CONFIGURATION, Item, Status


@control(
    "SC-01",
    "S3 Block Public Access is on for the account",
    SECURE_CONFIGURATION,
    "All four account-level S3 Block Public Access settings should be on, so no bucket "
    "can be made public by mistake.",
    "Turn on all four settings under S3 > Block Public Access settings for this account.",
)
def s3_account_block(c: Collector) -> list[Item]:
    config = h.account_public_access_block(c)
    resource = f"account {c.account_id}"
    if config is None:
        return [Item(Status.FAIL, resource, "account-level Block Public Access is not set")]
    off = [flag for flag in h.PAB_FLAGS if not config.get(flag)]
    if off:
        return [Item(Status.FAIL, resource, "off: " + ", ".join(off))]
    return [Item(Status.PASS, resource, "all four settings are on")]


def _per_bucket(c: Collector, check) -> list[Item]:
    items = []
    try:
        found = h.buckets(c)
    except AwsCallError as exc:
        return [error_item(exc)]
    for bucket in found:
        try:
            items.append(check(bucket))
        except AwsCallError as exc:
            items.append(error_item(exc, region=bucket["Region"], resource=bucket["Name"]))
    if not found:
        items.append(Item(Status.INFO, "s3", "no buckets found"))
    return items


@control(
    "SC-02",
    "S3 buckets block public access",
    SECURE_CONFIGURATION,
    "Each bucket is protected by Block Public Access, either its own settings or the account-level ones.",
    "Turn on Block Public Access on the bucket, or on the whole account (SC-01).",
)
def s3_bucket_block(c: Collector) -> list[Item]:
    account_ok = h.all_blocked(h.account_public_access_block(c))

    def check(bucket: dict) -> Item:
        name, region = bucket["Name"], bucket["Region"]
        try:
            data = c.call("s3", "get_public_access_block", region=region, Bucket=name)
            config = data.get("PublicAccessBlockConfiguration") or {}
        except AwsCallError as exc:
            if not h.is_missing(exc):
                raise
            config = None
        if h.all_blocked(config):
            return Item(Status.PASS, name, "bucket-level Block Public Access is on", region)
        if account_ok:
            return Item(Status.PASS, name, "covered by account-level Block Public Access", region)
        if config is None:
            return Item(Status.FAIL, name, "no Block Public Access settings on the bucket or account", region)
        off = [flag for flag in h.PAB_FLAGS if not config.get(flag)]
        return Item(Status.FAIL, name, "off: " + ", ".join(off), region)

    return _per_bucket(c, check)


@control(
    "SC-03",
    "S3 buckets have default encryption",
    SECURE_CONFIGURATION,
    "Each bucket encrypts new objects by default (SSE-S3 or SSE-KMS). AWS has applied "
    "SSE-S3 to new buckets since January 2023, so a FAIL usually means an old bucket.",
    "Set default encryption on the bucket, with SSE-KMS where you need key control.",
)
def s3_encryption(c: Collector) -> list[Item]:
    def check(bucket: dict) -> Item:
        name, region = bucket["Name"], bucket["Region"]
        try:
            data = c.call("s3", "get_bucket_encryption", region=region, Bucket=name)
        except AwsCallError as exc:
            if h.is_missing(exc):
                return Item(Status.FAIL, name, "no default encryption", region)
            raise
        rules = data.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        algos = sorted(
            {r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm", "?") for r in rules}
        )
        return Item(Status.PASS, name, "default encryption: " + ", ".join(algos), region)

    return _per_bucket(c, check)


def _denies_insecure_transport(policy_text: str) -> bool:
    try:
        policy = json.loads(policy_text)
    except (TypeError, ValueError):
        return False
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if st.get("Effect") != "Deny":
            continue
        for operator, values in (st.get("Condition") or {}).items():
            if operator.lower() != "bool":
                continue
            for key, value in values.items():
                if key.lower() == "aws:securetransport" and str(value).lower() == "false":
                    return True
    return False


@control(
    "SC-04",
    "S3 buckets refuse unencrypted (HTTP) requests",
    SECURE_CONFIGURATION,
    "The bucket policy has a Deny statement for aws:SecureTransport = false, so data "
    "can only be read or written over TLS.",
    "Add a Deny statement with the condition Bool aws:SecureTransport false to the bucket policy.",
)
def s3_tls_only(c: Collector) -> list[Item]:
    def check(bucket: dict) -> Item:
        name, region = bucket["Name"], bucket["Region"]
        try:
            data = c.call("s3", "get_bucket_policy", region=region, Bucket=name)
        except AwsCallError as exc:
            if h.is_missing(exc):
                return Item(Status.FAIL, name, "no bucket policy, so HTTP requests are not refused", region)
            raise
        if _denies_insecure_transport(data.get("Policy", "")):
            return Item(Status.PASS, name, "policy denies aws:SecureTransport = false", region)
        return Item(Status.FAIL, name, "policy has no Deny for aws:SecureTransport = false", region)

    return _per_bucket(c, check)


@control(
    "SC-05",
    "EBS volumes are encrypted",
    SECURE_CONFIGURATION,
    "EBS encryption by default is on in each region, and no existing volume is unencrypted.",
    "Turn on EBS encryption by default (EC2 > Settings). Existing volumes must be copied "
    "through an encrypted snapshot.",
)
def ebs_encryption(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        items = []
        default = c.call("ec2", "get_ebs_encryption_by_default", region=region)
        if default.get("EbsEncryptionByDefault"):
            items.append(Item(Status.PASS, "EBS encryption by default", "on", region))
        else:
            items.append(Item(Status.FAIL, "EBS encryption by default", "off", region))
        volumes = c.call("ec2", "describe_volumes", region=region, paginate=True).get("Volumes", [])
        unencrypted = [v for v in volumes if not v.get("Encrypted")]
        for vol in unencrypted:
            attached = ", ".join(a.get("InstanceId", "") for a in vol.get("Attachments", []))
            detail = f"unencrypted {vol.get('Size', '?')} GiB volume"
            detail += f", attached to {attached}" if attached else ", not attached"
            items.append(Item(Status.FAIL, vol["VolumeId"], detail, region))
        if volumes and not unencrypted:
            items.append(Item(Status.PASS, "EBS volumes", f"all {len(volumes)} volume(s) encrypted", region))
        return items

    return c.each_region(per_region)


@control(
    "SC-06",
    "RDS storage is encrypted",
    SECURE_CONFIGURATION,
    "Every RDS instance and Aurora cluster has StorageEncrypted set.",
    "Encryption can't be turned on in place. Restore an encrypted copy from a snapshot and switch over.",
)
def rds_encryption(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        items = []
        for cluster in h.db_clusters(c, region):
            status = Status.PASS if cluster.get("StorageEncrypted") else Status.FAIL
            detail = "encrypted" if status is Status.PASS else "not encrypted"
            items.append(Item(status, f"cluster {cluster['DBClusterIdentifier']}", detail, region))
        for db in h.db_instances(c, region):
            if db.get("DBClusterIdentifier"):
                continue  # storage belongs to the cluster
            status = Status.PASS if db.get("StorageEncrypted") else Status.FAIL
            detail = "encrypted" if status is Status.PASS else "not encrypted"
            items.append(Item(status, f"instance {db['DBInstanceIdentifier']}", detail, region))
        if not items:
            items.append(Item(Status.INFO, "rds", "no RDS instances or clusters", region))
        return items

    return c.each_region(per_region)


@control(
    "SC-07",
    "RDS instances are not publicly accessible",
    SECURE_CONFIGURATION,
    "No RDS instance has PubliclyAccessible set, so databases have no public endpoint.",
    "Modify the instance to turn off public access and connect through the VPC.",
)
def rds_public(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        items = []
        for db in h.db_instances(c, region):
            name = f"instance {db['DBInstanceIdentifier']}"
            if db.get("PubliclyAccessible"):
                items.append(Item(Status.FAIL, name, "PubliclyAccessible is true", region))
            else:
                items.append(Item(Status.PASS, name, "private", region))
        if not items:
            items.append(Item(Status.INFO, "rds", "no RDS instances", region))
        return items

    return c.each_region(per_region)


@control(
    "SC-08",
    "EC2 instances require IMDSv2",
    SECURE_CONFIGURATION,
    "Running instances set HttpTokens = required, which blocks the SSRF-style credential "
    "theft that IMDSv1 allows.",
    "Set the instance metadata option HttpTokens to required (and in launch templates).",
)
def imdsv2(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        items = []
        for inst in h.instances(c, region):
            options = inst.get("MetadataOptions", {})
            tokens = options.get("HttpTokens", "optional")
            name = h.instance_name(inst)
            if options.get("HttpEndpoint") == "disabled":
                items.append(Item(Status.PASS, name, "metadata endpoint disabled", region))
            elif tokens == "required":
                items.append(Item(Status.PASS, name, "IMDSv2 required", region))
            else:
                items.append(Item(Status.FAIL, name, f"HttpTokens is {tokens} (IMDSv1 allowed)", region))
        if not items:
            items.append(Item(Status.INFO, "ec2", "no running instances", region))
        return items

    return c.each_region(per_region)
