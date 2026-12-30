"""Boundary firewalls: security groups."""

from __future__ import annotations

from aws_evidence_collector.collector import Collector
from aws_evidence_collector.controls.registry import control
from aws_evidence_collector.models import FIREWALLS, Item, Status

ADMIN_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    135: "RPC",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle",
    2375: "Docker API",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM HTTPS",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}
WEB_PORTS = {80, 443}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


def security_groups(c: Collector, region: str) -> list[dict]:
    return c.call("ec2", "describe_security_groups", region=region, paginate=True).get("SecurityGroups", [])


def open_rules(group: dict) -> list[tuple[str, int, int, str]]:
    """Ingress rules open to the internet as (protocol, from_port, to_port, cidr)."""
    found = []
    for perm in group.get("IpPermissions", []):
        protocol = str(perm.get("IpProtocol", "-1"))
        if protocol not in ("tcp", "udp", "6", "17", "-1"):
            continue
        cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
        cidrs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
        for cidr in cidrs:
            if cidr in OPEN_CIDRS:
                if protocol == "-1":
                    found.append(("all", 0, 65535, cidr))
                else:
                    name = {"6": "tcp", "17": "udp"}.get(protocol, protocol)
                    found.append((name, perm.get("FromPort", 0), perm.get("ToPort", 65535), cidr))
    return found


def _label(group: dict) -> str:
    return f"{group['GroupId']} ({group.get('GroupName', '')})"


def _describe(protocol: str, start: int, end: int, cidr: str) -> str:
    if protocol == "all":
        return f"all traffic from {cidr}"
    ports = str(start) if start == end else f"{start}-{end}"
    return f"{protocol} {ports} from {cidr}"


@control(
    "FW-01",
    "No admin or database ports open to the internet",
    FIREWALLS,
    "Security groups must not allow SSH, RDP, database or other management ports from 0.0.0.0/0 or ::/0.",
    "Remove the rule, or limit it to known IP ranges. Use SSM Session Manager or a VPN for admin access.",
)
def admin_ports_open(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        items = []
        for group in security_groups(c, region):
            exposed = []
            for protocol, start, end, cidr in open_rules(group):
                if protocol == "udp":
                    continue
                hits = [f"{n} ({p})" for p, n in ADMIN_PORTS.items() if start <= p <= end]
                if not hits:
                    continue
                if protocol != "all" and start == end:
                    exposed.append(f"{hits[0]} open to {cidr}")
                else:
                    exposed.append(f"{_describe(protocol, start, end, cidr)} includes {', '.join(hits)}")
            if exposed:
                items.append(Item(Status.FAIL, _label(group), "; ".join(exposed), region))
            else:
                items.append(Item(Status.PASS, _label(group), "no admin ports open to the internet", region))
        return items or [Item(Status.INFO, "security groups", "no security groups", region)]

    return c.each_region(per_region)


@control(
    "FW-02",
    "Default security groups block all traffic",
    FIREWALLS,
    "The default security group of each VPC should have no inbound or outbound rules, "
    "so nothing ends up in it by accident.",
    "Remove all rules from the default security group and use named groups instead.",
)
def default_groups_closed(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        items = []
        for group in security_groups(c, region):
            if group.get("GroupName") != "default":
                continue
            inbound = len(group.get("IpPermissions", []))
            outbound = len(group.get("IpPermissionsEgress", []))
            label = f"{group['GroupId']} (default, {group.get('VpcId', 'no VPC')})"
            if inbound or outbound:
                detail = f"{inbound} inbound and {outbound} outbound rule(s)"
                items.append(Item(Status.FAIL, label, detail, region))
            else:
                items.append(Item(Status.PASS, label, "no rules", region))
        return items or [Item(Status.INFO, "security groups", "no default security groups", region)]

    return c.each_region(per_region)


@control(
    "FW-03",
    "Other ports open to the internet are reviewed",
    FIREWALLS,
    "Lists every other port open to 0.0.0.0/0 or ::/0. Ports 80 and 443 are reported as "
    "INFO, since they are normal for a public load balancer.",
    "Close ports that don't need to be public, or put the service behind a load balancer.",
)
def other_ports_open(c: Collector) -> list[Item]:
    def per_region(region: str) -> list[Item]:
        items = []
        for group in security_groups(c, region):
            web, other = [], []
            for protocol, start, end, cidr in open_rules(group):
                text = _describe(protocol, start, end, cidr)
                if protocol != "udp" and any(start <= p <= end for p in ADMIN_PORTS):
                    continue  # reported by FW-01
                if protocol == "tcp" and start == end and start in WEB_PORTS:
                    web.append(text)
                else:
                    other.append(text)
            if other:
                items.append(Item(Status.FAIL, _label(group), "; ".join(other), region))
            elif web:
                detail = "; ".join(web) + " (web ports, confirm this group is for a public endpoint)"
                items.append(Item(Status.INFO, _label(group), detail, region))
        if not items:
            items.append(Item(Status.PASS, "security groups", "no other ports open to the internet", region))
        return items

    return c.each_region(per_region)
