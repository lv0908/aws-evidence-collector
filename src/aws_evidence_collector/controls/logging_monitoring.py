"""Logging and monitoring: CloudTrail, VPC flow logs, load balancer logs, AWS Config."""

from __future__ import annotations

from aws_evidence_collector.collector import AwsCallError, Collector, error_item
from aws_evidence_collector.controls.registry import control
from aws_evidence_collector.models import LOGGING, Item, Status


def trails(c: Collector) -> list[dict]:
    if "trails" not in c.memo:
        data = c.call("cloudtrail", "describe_trails", region=c.home_region, includeShadowTrails=True)
        c.memo["trails"] = data.get("trailList", [])
    return c.memo["trails"]


@control(
    "LG-01",
    "CloudTrail records all regions",
    LOGGING,
    "At least one multi-region CloudTrail trail exists and is logging, so API activity "
    "in every region is kept.",
    "Create a multi-region trail (or an organization trail) that writes to a protected S3 bucket.",
)
def cloudtrail_on(c: Collector) -> list[Item]:
    items = []
    logging_multi = False
    for trail in trails(c):
        name = trail.get("Name", "?")
        region = trail.get("HomeRegion", c.home_region)
        try:
            status = c.call("cloudtrail", "get_trail_status", region=region, Name=trail.get("TrailARN", name))
        except AwsCallError as exc:
            items.append(error_item(exc, region=region, resource=f"trail {name}"))
            continue
        is_logging = bool(status.get("IsLogging"))
        multi = bool(trail.get("IsMultiRegionTrail"))
        scope = "multi-region" if multi else "single-region"
        org = ", organization trail" if trail.get("IsOrganizationTrail") else ""
        state = "logging" if is_logging else "NOT logging"
        detail = f"{scope}{org}, {state}, bucket {trail.get('S3BucketName', '?')}"
        if multi and is_logging:
            logging_multi = True
            items.append(Item(Status.PASS, f"trail {name}", detail, region))
        elif not is_logging:
            items.append(Item(Status.FAIL, f"trail {name}", detail, region))
        else:
            items.append(Item(Status.INFO, f"trail {name}", detail, region))
    if not logging_multi:
        items.append(Item(Status.FAIL, "CloudTrail", "no multi-region trail is logging"))
    return items


@control(
    "LG-02",
    "CloudTrail log files are validated and encrypted",
    LOGGING,
    "Each trail has log file validation on (so tampering can be detected) and is reported "
    "with its encryption setting.",
    "Turn on log file validation for the trail. Use SSE-KMS for the log files if you need key control.",
)
def cloudtrail_integrity(c: Collector) -> list[Item]:
    items = []
    for trail in trails(c):
        name = f"trail {trail.get('Name', '?')}"
        region = trail.get("HomeRegion", c.home_region)
        kms = "SSE-KMS" if trail.get("KmsKeyId") else "SSE-S3"
        if trail.get("LogFileValidationEnabled"):
            items.append(Item(Status.PASS, name, f"log file validation on, encryption {kms}", region))
        else:
            items.append(Item(Status.FAIL, name, f"log file validation off, encryption {kms}", region))
    return items or [Item(Status.FAIL, "CloudTrail", "no trails")]


@control(
    "LG-03",
    "VPC flow logs are on",
    LOGGING,
    "Every VPC has at least one active flow log, so blocked and allowed traffic can be investigated later.",
    "Create a flow log for the VPC to CloudWatch Logs or S3 (REJECT only is a cheap start).",
)
def flow_logs(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        vpcs = c.call("ec2", "describe_vpcs", region=region, paginate=True).get("Vpcs", [])
        logs = c.call("ec2", "describe_flow_logs", region=region, paginate=True).get("FlowLogs", [])
        active: dict[str, list[str]] = {}
        for log in logs:
            if log.get("FlowLogStatus") == "ACTIVE":
                active.setdefault(log.get("ResourceId", ""), []).append(
                    f"{log.get('TrafficType', '?')} to {log.get('LogDestinationType', '?')}"
                )
        items = []
        for vpc in vpcs:
            vpc_id = vpc["VpcId"]
            label = f"{vpc_id}{' (default)' if vpc.get('IsDefault') else ''}"
            if vpc_id in active:
                items.append(Item(Status.PASS, label, "flow log: " + ", ".join(active[vpc_id]), region))
            else:
                items.append(Item(Status.FAIL, label, "no active flow log", region))
        if not items:
            items.append(Item(Status.INFO, "vpc", "no VPCs", region))
        return items

    return c.each_region(per_region)


@control(
    "LG-04",
    "Load balancer access logs are on",
    LOGGING,
    "Application and Network Load Balancers write access logs to S3.",
    "Turn on access logs in the load balancer attributes and point them at a log bucket.",
)
def lb_access_logs(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        lbs = c.call("elbv2", "describe_load_balancers", region=region, paginate=True).get(
            "LoadBalancers", []
        )
        items = []
        for lb in lbs:
            if lb.get("Type") == "gateway":
                continue
            attrs = c.call(
                "elbv2",
                "describe_load_balancer_attributes",
                region=region,
                LoadBalancerArn=lb["LoadBalancerArn"],
            ).get("Attributes", [])
            values = {a["Key"]: a.get("Value") for a in attrs}
            name = f"{lb.get('Type', 'lb')} {lb.get('LoadBalancerName', '?')}"
            if values.get("access_logs.s3.enabled") == "true":
                bucket = values.get("access_logs.s3.bucket", "?")
                items.append(Item(Status.PASS, name, f"access logs to {bucket}", region))
            else:
                items.append(Item(Status.FAIL, name, "access logs off", region))
        if not items:
            items.append(Item(Status.INFO, "elbv2", "no application or network load balancers", region))
        return items

    return c.each_region(per_region)


@control(
    "LG-05",
    "AWS Config is recording",
    LOGGING,
    "An AWS Config recorder is running in each scanned region, keeping a history of resource changes.",
    "Set up AWS Config in the region, recording all supported resource types.",
)
def config_recording(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        recorders = c.call("config", "describe_configuration_recorders", region=region).get(
            "ConfigurationRecorders", []
        )
        if not recorders:
            return [Item(Status.FAIL, "AWS Config", "no configuration recorder", region)]
        statuses = c.call("config", "describe_configuration_recorder_status", region=region).get(
            "ConfigurationRecordersStatus", []
        )
        items = []
        for st in statuses:
            name = f"recorder {st.get('name', '?')}"
            if st.get("recording"):
                last = st.get("lastStatus", "?")
                result = Status.PASS if last in ("SUCCESS", "PENDING") else Status.FAIL
                items.append(Item(result, name, f"recording, last status {last}", region))
            else:
                items.append(Item(Status.FAIL, name, "not recording", region))
        return items or [Item(Status.FAIL, "AWS Config", "recorder has no status", region)]

    return c.each_region(per_region)
