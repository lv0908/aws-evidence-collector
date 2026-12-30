"""Runs controls against a collector."""

from __future__ import annotations

import time

from aws_evidence_collector.collector import AwsCallError, Collector, ReadOnlyViolation, error_item
from aws_evidence_collector.controls import all_controls, get_control
from aws_evidence_collector.models import Control, ControlResult


class UnknownControl(ValueError):
    pass


def select_controls(only: list[str] | None = None, skip: list[str] | None = None) -> list[Control]:
    """Controls to run. IDs or prefixes (e.g. "FW" or "UA-0") are accepted."""
    controls = all_controls()
    known = {c.id for c in controls}

    def matches(control_id: str, patterns: list[str]) -> bool:
        return any(control_id.startswith(p.strip().upper()) for p in patterns if p.strip())

    for pattern in (only or []) + (skip or []):
        if not any(matches(k, [pattern]) for k in known):
            raise UnknownControl(f"unknown control: {pattern}")
    if only:
        controls = [c for c in controls if matches(c.id, only)]
    if skip:
        controls = [c for c in controls if not matches(c.id, skip)]
    return controls


def run_control(collector: Collector, control: Control) -> ControlResult:
    collector.current_control = control.id
    started = time.monotonic()
    error = None
    try:
        items = control.run(collector)
    except ReadOnlyViolation:
        raise
    except AwsCallError as exc:
        items = [error_item(exc)]
        error = str(exc)
    except Exception as exc:  # a bug in one control must not lose the rest of the evidence
        items = []
        error = f"{type(exc).__name__}: {exc}"
    finally:
        collector.current_control = None
    return ControlResult(
        control=control,
        items=items,
        evidence=collector.evidence_for(control.id),
        duration_seconds=time.monotonic() - started,
        error=error,
    )


def run_controls(collector: Collector, controls: list[Control], progress=None) -> list[ControlResult]:
    results = []
    for control in controls:
        if progress:
            progress(control)
        results.append(run_control(collector, control))
    return results


__all__ = ["get_control", "run_controls", "select_controls"]
