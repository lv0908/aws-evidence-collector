"""Data types shared by the controls, the collector and the reports."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aws_evidence_collector.collector import Collector


class Status(str, Enum):
    PASS = "PASS"  # noqa: S105 - a status name, not a password
    FAIL = "FAIL"
    INFO = "INFO"
    ERROR = "ERROR"

    def __str__(self) -> str:
        return self.value


# The five Cyber Essentials technical control areas, plus a group for wider
# good practice that auditors usually ask for (logging and backups).
FIREWALLS = "Firewalls"
SECURE_CONFIGURATION = "Secure configuration"
SECURITY_UPDATES = "Security update management"
USER_ACCESS = "User access control"
MALWARE = "Malware protection"
LOGGING = "Logging and monitoring"
BACKUPS = "Backup and recovery"

AREAS = (
    FIREWALLS,
    SECURE_CONFIGURATION,
    SECURITY_UPDATES,
    USER_ACCESS,
    MALWARE,
    LOGGING,
    BACKUPS,
)

CYBER_ESSENTIALS_AREAS = AREAS[:5]


@dataclass
class Item:
    """One result line for one resource (a bucket, a security group, a region...)."""

    status: Status
    resource: str
    detail: str
    region: str = "global"

    def to_dict(self) -> dict:
        return {
            "status": self.status.value,
            "resource": self.resource,
            "region": self.region,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    area: str
    description: str
    remediation: str
    run: Callable[[Collector], list[Item]] = field(compare=False, repr=False)


@dataclass
class ControlResult:
    control: Control
    items: list[Item]
    evidence: list[str]
    duration_seconds: float = 0.0
    error: str | None = None

    @property
    def status(self) -> Status:
        return overall_status(self.items, self.error)

    def counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Status}
        for item in self.items:
            counts[item.status.value] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "id": self.control.id,
            "title": self.control.title,
            "area": self.control.area,
            "status": self.status.value,
            "description": self.control.description,
            "remediation": self.control.remediation,
            "counts": self.counts(),
            "items": [i.to_dict() for i in self.items],
            "evidence": self.evidence,
            "error": self.error,
            "duration_seconds": round(self.duration_seconds, 3),
        }


def overall_status(items: list[Item], error: str | None = None) -> Status:
    """FAIL beats ERROR beats PASS beats INFO."""
    statuses = {i.status for i in items}
    if Status.FAIL in statuses:
        return Status.FAIL
    if error or Status.ERROR in statuses:
        return Status.ERROR
    if Status.PASS in statuses:
        return Status.PASS
    return Status.INFO
