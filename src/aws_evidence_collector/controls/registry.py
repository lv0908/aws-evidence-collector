"""Holds every control. Control modules register themselves with ``@control``."""

from __future__ import annotations

from collections.abc import Callable

from aws_evidence_collector.models import AREAS, Control, Item

_CONTROLS: dict[str, Control] = {}


def control(
    id: str, title: str, area: str, description: str, remediation: str
) -> Callable[[Callable[..., list[Item]]], Callable[..., list[Item]]]:
    if area not in AREAS:
        raise ValueError(f"unknown area {area!r}")

    def register(fn: Callable[..., list[Item]]) -> Callable[..., list[Item]]:
        if id in _CONTROLS:
            raise ValueError(f"duplicate control id {id}")
        _CONTROLS[id] = Control(id, title, area, description, remediation, fn)
        return fn

    return register


def all_controls() -> list[Control]:
    order = {area: n for n, area in enumerate(AREAS)}
    return sorted(_CONTROLS.values(), key=lambda c: (order[c.area], c.id))


def get_control(control_id: str) -> Control:
    return _CONTROLS[control_id.upper()]
