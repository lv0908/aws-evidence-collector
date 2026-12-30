"""Backup and recovery: AWS Backup plans and coverage, RDS backups, S3 versioning."""

from __future__ import annotations

from aws_evidence_collector.collector import AwsCallError, Collector, error_item
from aws_evidence_collector.controls import helpers as h
from aws_evidence_collector.controls.registry import control
from aws_evidence_collector.models import BACKUPS, Item, Status

MIN_RDS_RETENTION_DAYS = 7


def _protected(c: Collector, region: str) -> set[str]:
    data = c.call("backup", "list_protected_resources", region=region, paginate=True)
    return {r.get("ResourceArn", "") for r in data.get("Results", [])}


@control(
    "BK-01",
    "AWS Backup plans exist where there is data",
    BACKUPS,
    "Each region with RDS databases or EBS volumes has at least one AWS Backup plan.",
    "Create a backup plan with a schedule and retention that match your recovery needs, "
    "and assign resources to it by tag.",
)
def backup_plans(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        plans = c.call("backup", "list_backup_plans", region=region, paginate=True).get("BackupPlansList", [])
        if plans:
            names = ", ".join(p.get("BackupPlanName", "?") for p in plans)
            return [Item(Status.PASS, "AWS Backup", f"{len(plans)} plan(s): {names}", region)]
        has_data = bool(h.db_instances(c, region)) or bool(
            c.call("ec2", "describe_volumes", region=region, paginate=True).get("Volumes")
        )
        if has_data:
            return [
                Item(Status.FAIL, "AWS Backup", "no backup plans, but the region has RDS or EBS data", region)
            ]
        return [Item(Status.INFO, "AWS Backup", "no backup plans and no RDS or EBS data", region)]

    return c.each_region(per_region)


@control(
    "BK-02",
    "Databases and instances have an AWS Backup recovery point",
    BACKUPS,
    "Each RDS instance or cluster and each running EC2 instance appears in AWS Backup's "
    "protected resources (it has at least one recovery point). Native RDS automated "
    "backups are covered by BK-03.",
    "Assign the resource to a backup plan and check the first backup job finishes.",
)
def backup_coverage(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        protected = _protected(c, region)
        resources = []
        for cluster in h.db_clusters(c, region):
            resources.append((f"cluster {cluster['DBClusterIdentifier']}", cluster.get("DBClusterArn", "")))
        for db in h.db_instances(c, region):
            if not db.get("DBClusterIdentifier"):
                resources.append((f"instance {db['DBInstanceIdentifier']}", db.get("DBInstanceArn", "")))
        for inst in h.instances(c, region):
            arn = f"arn:aws:ec2:{region}:{c.account_id}:instance/{inst['InstanceId']}"
            resources.append((h.instance_name(inst), arn))
        items = []
        for label, arn in resources:
            if arn in protected:
                items.append(Item(Status.PASS, label, "has an AWS Backup recovery point", region))
            else:
                items.append(Item(Status.FAIL, label, "no AWS Backup recovery point", region))
        if not items:
            items.append(Item(Status.INFO, "backup", "no RDS databases or running instances", region))
        return items

    return c.each_region(per_region)


@control(
    "BK-03",
    f"RDS automated backups are kept at least {MIN_RDS_RETENTION_DAYS} days",
    BACKUPS,
    f"RDS instances and Aurora clusters keep automated backups for "
    f"{MIN_RDS_RETENTION_DAYS} days or more. Deletion protection is shown too.",
    "Raise BackupRetentionPeriod and turn on deletion protection for production databases.",
)
def rds_retention(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        entries = [(f"cluster {cl['DBClusterIdentifier']}", cl) for cl in h.db_clusters(c, region)]
        entries += [
            (f"instance {db['DBInstanceIdentifier']}", db)
            for db in h.db_instances(c, region)
            if not db.get("DBClusterIdentifier")
        ]
        items = []
        for label, db in entries:
            days = db.get("BackupRetentionPeriod", 0) or 0
            protection = "on" if db.get("DeletionProtection") else "off"
            detail = f"retention {days} day(s), deletion protection {protection}"
            result = Status.PASS if days >= MIN_RDS_RETENTION_DAYS else Status.FAIL
            items.append(Item(result, label, detail, region))
        if not items:
            items.append(Item(Status.INFO, "rds", "no RDS instances or clusters", region))
        return items

    return c.each_region(per_region)


@control(
    "BK-04",
    "S3 versioning is reviewed",
    BACKUPS,
    "Shows the versioning state of every bucket. Versioning lets deleted or overwritten "
    "objects be recovered. Buckets without it are INFO, since some (temporary or log "
    "buckets) don't need it.",
    "Turn on versioning, with a lifecycle rule to expire old versions, for buckets that hold "
    "data you can't recreate.",
)
def s3_versioning(c: Collector) -> list[Item]:
    try:
        found = h.buckets(c)
    except AwsCallError as exc:
        return [error_item(exc)]
    items = []
    for bucket in found:
        name, region = bucket["Name"], bucket["Region"]
        try:
            status = c.call("s3", "get_bucket_versioning", region=region, Bucket=name).get("Status")
        except AwsCallError as exc:
            items.append(error_item(exc, region=region, resource=name))
            continue
        if status == "Enabled":
            items.append(Item(Status.PASS, name, "versioning enabled", region))
        else:
            items.append(
                Item(Status.INFO, name, f"versioning {status.lower() if status else 'never enabled'}", region)
            )
    return items or [Item(Status.INFO, "s3", "no buckets found")]
