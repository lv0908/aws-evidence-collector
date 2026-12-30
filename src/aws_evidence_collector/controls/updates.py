"""Security update management: SSM patching, Inspector findings, runtimes."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from aws_evidence_collector.collector import Collector
from aws_evidence_collector.controls import helpers as h
from aws_evidence_collector.controls.registry import control
from aws_evidence_collector.models import SECURITY_UPDATES, Item, Status

# Cyber Essentials asks for critical and high-risk updates within 14 days.
PATCH_DAYS = 14
FINDINGS_PAGE = 100

# Lambda runtimes past AWS's deprecation date when this release was made.
# Check https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html for the current list.
DEPRECATED_RUNTIMES = {
    "python2.7", "python3.6", "python3.7", "python3.8", "python3.9",
    "nodejs", "nodejs4.3", "nodejs4.3-edge", "nodejs6.10", "nodejs8.10",
    "nodejs10.x", "nodejs12.x", "nodejs14.x", "nodejs16.x", "nodejs18.x",
    "java8", "dotnetcore1.0", "dotnetcore2.0", "dotnetcore2.1", "dotnetcore3.1",
    "dotnet5.0", "dotnet6", "dotnet7", "ruby2.5", "ruby2.7", "ruby3.2",
    "go1.x", "provided",
}  # fmt: skip


@control(
    "SU-01",
    "EC2 instances are managed by Systems Manager",
    SECURITY_UPDATES,
    "Every running EC2 instance is registered with SSM and online, so it can be patched "
    "and its patch state reported.",
    "Install or start the SSM agent and attach an instance profile with AmazonSSMManagedInstanceCore.",
)
def ssm_managed(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        running = h.instances(c, region)
        if not running:
            return [Item(Status.INFO, "ec2", "no running instances", region)]
        info = c.call("ssm", "describe_instance_information", region=region, paginate=True)
        managed = {i["InstanceId"]: i.get("PingStatus") for i in info.get("InstanceInformationList", [])}
        items = []
        for inst in running:
            name = h.instance_name(inst)
            ping = managed.get(inst["InstanceId"])
            if ping == "Online":
                items.append(Item(Status.PASS, name, "managed by SSM, online", region))
            elif ping:
                items.append(Item(Status.FAIL, name, f"managed by SSM, ping status {ping}", region))
            else:
                items.append(Item(Status.FAIL, name, "not managed by SSM", region))
        return items

    return c.each_region(per_region)


@control(
    "SU-02",
    "Managed instances are patch compliant",
    SECURITY_UPDATES,
    "SSM Patch Manager reports every scanned instance as COMPLIANT.",
    "Run a patch baseline Install operation (for example through a maintenance window) "
    "and fix instances that stay non-compliant.",
)
def patch_compliance(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        data = c.call(
            "ssm",
            "list_resource_compliance_summaries",
            region=region,
            paginate=True,
            Filters=[{"Key": "ComplianceType", "Values": ["Patch"], "Type": "EQUAL"}],
        )
        items = []
        for summary in data.get("ResourceComplianceSummaryItems", []):
            resource = summary.get("ResourceId", "?")
            status = summary.get("Status")
            when = (summary.get("ExecutionSummary") or {}).get("ExecutionTime")
            scanned = f", last scan {when}" if when else ""
            if status == "COMPLIANT":
                items.append(Item(Status.PASS, resource, f"compliant{scanned}", region))
            else:
                counts = summary.get("NonCompliantSummary", {}).get("SeveritySummary", {})
                parts = [f"{k.replace('Count', '').lower()} {v}" for k, v in counts.items() if v]
                missing = f" ({', '.join(parts)})" if parts else ""
                items.append(Item(Status.FAIL, resource, f"non-compliant{missing}{scanned}", region))
        if not items:
            items.append(Item(Status.INFO, "patch compliance", "no patch compliance data", region))
        return items

    return c.each_region(per_region)


@control(
    "SU-03",
    f"No critical or high vulnerabilities open longer than {PATCH_DAYS} days",
    SECURITY_UPDATES,
    f"Uses Amazon Inspector to count active critical and high findings, and lists "
    f"resources with such findings first seen more than {PATCH_DAYS} days ago.",
    f"Patch or rebuild affected instances and images within {PATCH_DAYS} days of a fix being released.",
)
def overdue_findings(c: Collector) -> list[Item]:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=PATCH_DAYS)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )

    def per_region(region: str) -> list[Item]:
        items = []
        agg = c.call("inspector2", "list_finding_aggregations", region=region, aggregationType="ACCOUNT")
        for response in agg.get("responses", []):
            counts = response.get("accountAggregation", {}).get("severityCounts", {})
            detail = "active findings: " + ", ".join(
                f"{level} {counts.get(level, 0)}" for level in ("critical", "high", "medium")
            )
            items.append(Item(Status.INFO, "Inspector totals", detail, region))
        data = c.call(
            "inspector2",
            "list_findings",
            region=region,
            maxResults=FINDINGS_PAGE,
            filterCriteria={
                "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
                "severity": [
                    {"comparison": "EQUALS", "value": "CRITICAL"},
                    {"comparison": "EQUALS", "value": "HIGH"},
                ],
                "firstObservedAt": [{"endInclusive": cutoff.isoformat()}],
            },
        )
        by_resource: dict[str, list[str]] = defaultdict(list)
        for finding in data.get("findings", []):
            for res in finding.get("resources", []) or [{"id": "unknown"}]:
                by_resource[res.get("id", "unknown")].append(
                    f"{finding.get('severity', '?')}: {finding.get('title', 'finding')}"
                )
        for resource, titles in sorted(by_resource.items()):
            shown = "; ".join(titles[:3]) + (f"; and {len(titles) - 3} more" if len(titles) > 3 else "")
            detail = f"{len(titles)} finding(s) older than {PATCH_DAYS} days: {shown}"
            items.append(Item(Status.FAIL, resource, detail, region))
        if data.get("nextToken"):
            items.append(
                Item(
                    Status.INFO,
                    "Inspector",
                    f"more than {FINDINGS_PAGE} overdue findings, only the first {FINDINGS_PAGE} are listed",
                    region,
                )
            )
        if not by_resource:
            items.append(
                Item(
                    Status.PASS,
                    "Inspector",
                    f"no critical or high findings older than {PATCH_DAYS} days",
                    region,
                )
            )
        return items

    return c.each_region(per_region)


@control(
    "SU-04",
    "RDS minor version upgrades are automatic",
    SECURITY_UPDATES,
    "RDS instances have AutoMinorVersionUpgrade turned on, so engine security fixes "
    "are applied in the maintenance window.",
    "Turn on auto minor version upgrade, or document how engine patches are applied instead.",
)
def rds_minor_upgrades(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        items = []
        for db in h.db_instances(c, region):
            name = f"instance {db['DBInstanceIdentifier']}"
            engine = f"{db.get('Engine', '?')} {db.get('EngineVersion', '')}".strip()
            if db.get("AutoMinorVersionUpgrade"):
                items.append(Item(Status.PASS, name, f"{engine}, auto minor upgrade on", region))
            else:
                items.append(Item(Status.FAIL, name, f"{engine}, auto minor upgrade off", region))
        if not items:
            items.append(Item(Status.INFO, "rds", "no RDS instances", region))
        return items

    return c.each_region(per_region)


@control(
    "SU-05",
    "Lambda functions use supported runtimes",
    SECURITY_UPDATES,
    "No Lambda function uses a runtime that AWS has deprecated and no longer patches.",
    "Move the function to a supported runtime version and redeploy.",
)
def lambda_runtimes(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        functions = c.call("lambda", "list_functions", region=region, paginate=True).get("Functions", [])
        items = []
        for fn in functions:
            runtime = fn.get("Runtime")
            if not runtime:
                items.append(
                    Item(Status.INFO, fn["FunctionName"], "container image (runtime not reported)", region)
                )
            elif runtime in DEPRECATED_RUNTIMES:
                items.append(Item(Status.FAIL, fn["FunctionName"], f"deprecated runtime {runtime}", region))
            else:
                items.append(Item(Status.PASS, fn["FunctionName"], f"runtime {runtime}", region))
        if not items:
            items.append(Item(Status.INFO, "lambda", "no functions", region))
        return items

    return c.each_region(per_region)
