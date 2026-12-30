"""Importing this package registers every control."""

from aws_evidence_collector.controls import (  # noqa: F401
    access,
    backups,
    firewalls,
    logging_monitoring,
    malware,
    secure_config,
    updates,
)
from aws_evidence_collector.controls.registry import all_controls, get_control

__all__ = ["all_controls", "get_control"]
