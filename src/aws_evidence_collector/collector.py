"""Makes every AWS call, enforces the allowlist and records the evidence.

Controls never touch boto3 directly. They call :meth:`Collector.call`, which:

1. refuses any operation that is not in :mod:`aws_evidence_collector.allowlist`,
2. reuses the response if the same call was already made for another control,
3. strips values that could be secrets (Lambda environment variables, user data),
4. records the call, its parameters, an equivalent AWS CLI command, the time
   and the response, so it can be written out as raw evidence.

As a second layer, every real boto3 client also gets a botocore ``before-call``
hook that refuses non-allowlisted operations, so the guard still holds if some
code ever reached the client another way.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from botocore import xform_name
from botocore.exceptions import BotoCoreError, ClientError

from aws_evidence_collector.allowlist import is_allowed
from aws_evidence_collector.models import Item, Status

# Services whose data is account-wide. Calls are recorded under "global".
GLOBAL_SERVICES = {"iam", "sts", "s3control"}

REDACTED = "<redacted>"
_SENSITIVE_KEYS = {"UserData"}


class ReadOnlyViolation(RuntimeError):
    """Raised when code tries to call an operation outside the allowlist."""


class AwsCallError(Exception):
    """An AWS call failed (access denied, not enabled, not found...)."""

    def __init__(self, service: str, operation: str, code: str, message: str) -> None:
        super().__init__(f"{service}.{operation}: {code}: {message}")
        self.service = service
        self.operation = operation
        self.code = code
        self.message = message


@dataclass
class CallRecord:
    number: int
    service: str
    region: str
    operation: str
    params: dict[str, Any]
    called_at: str
    duration_ms: int
    ok: bool
    response: Any = None
    error_code: str | None = None
    error_message: str | None = None
    controls: list[str] = field(default_factory=list)

    @property
    def evidence_file(self) -> str:
        return f"raw/{self.number:04d}_{self.service}_{self.region}_{self.operation}.json"

    def cli_equivalent(self) -> str:
        return cli_equivalent(self.service, self.operation, self.params, self.region)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "call": self.number,
            "service": self.service,
            "region": self.region,
            "operation": self.operation,
            "parameters": self.params,
            "cli_equivalent": self.cli_equivalent(),
            "called_at": self.called_at,
            "duration_ms": self.duration_ms,
            "status": "ok" if self.ok else "error",
            "used_by_controls": self.controls,
        }
        if self.ok:
            data["response"] = self.response
        else:
            data["error"] = {"code": self.error_code, "message": self.error_message}
        return data


def cli_equivalent(service: str, operation: str, params: dict[str, Any], region: str) -> str:
    """Rough AWS CLI command for a boto3 call, for the auditor's log."""
    cli_service = {"s3": "s3api"}.get(service, service)
    parts = ["aws", cli_service, operation.replace("_", "-")]
    for key, value in params.items():
        flag = "--" + xform_name(key).replace("_", "-")
        if isinstance(value, bool):
            parts.append(flag if value else "--no-" + flag[2:])
            continue
        text = value if isinstance(value, str) else json.dumps(value, default=str)
        parts.append(f"{flag} {_quote(text)}")
    if region != "global":
        parts.append(f"--region {region}")
    return " ".join(parts)


def _quote(text: str) -> str:
    if text and all(c.isalnum() or c in "-_./:=@" for c in text):
        return text
    return "'" + text.replace("'", "'\\''") + "'"


def sanitize(value: Any) -> Any:
    """Copy of a response with secret-looking values replaced.

    Lambda ``Environment.Variables`` values and any ``UserData`` field are
    replaced, and ``ResponseMetadata`` is dropped. Names are kept so the
    evidence still shows what exists.
    """
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key == "ResponseMetadata":
                continue
            if key in _SENSITIVE_KEYS:
                out[key] = REDACTED
            elif key == "Environment" and isinstance(item, dict) and "Variables" in item:
                env = dict(item)
                env["Variables"] = {name: REDACTED for name in item.get("Variables") or {}}
                out[key] = sanitize(env)
            else:
                out[key] = sanitize(item)
        return out
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def install_guard(client: Any, service: str) -> Any:
    """Register a botocore hook that refuses non-allowlisted operations."""

    def _before_call(model: Any = None, **_: Any) -> None:
        operation = xform_name(model.name)
        if not is_allowed(service, operation):
            raise ReadOnlyViolation(f"blocked AWS call outside the allowlist: {service}.{operation}")

    client.meta.events.register("before-call", _before_call)
    return client


class Boto3ClientFactory:
    """Creates guarded boto3 clients, one per service and region."""

    def __init__(self, session: Any) -> None:
        self._session = session
        self._clients: dict[tuple[str, str], Any] = {}

    def client(self, service: str, region: str) -> Any:
        key = (service, region)
        if key not in self._clients:
            from botocore.config import Config

            config = Config(
                retries={"max_attempts": 5, "mode": "adaptive"}, user_agent_extra="aws-evidence-collector"
            )
            raw = self._session.client(service, region_name=region, config=config)
            self._clients[key] = install_guard(raw, service)
        return self._clients[key]


class Collector:
    """Runs AWS calls for the controls and keeps the evidence."""

    def __init__(
        self,
        factory: Any,
        regions: list[str],
        account_id: str = "unknown",
        caller_arn: str = "unknown",
    ) -> None:
        if not regions:
            raise ValueError("at least one region is needed")
        self.factory = factory
        self.regions = list(regions)
        self.account_id = account_id
        self.caller_arn = caller_arn
        self.calls: list[CallRecord] = []
        self._cache: dict[str, CallRecord] = {}
        self.current_control: str | None = None
        self.memo: dict[str, Any] = {}

    @property
    def home_region(self) -> str:
        return self.regions[0]

    def call(
        self,
        service: str,
        operation: str,
        region: str | None = None,
        paginate: bool = False,
        **params: Any,
    ) -> dict[str, Any]:
        """Call one allowlisted operation and return the sanitized response.

        Raises :class:`ReadOnlyViolation` for operations outside the allowlist
        and :class:`AwsCallError` when AWS returns an error.
        """
        if not is_allowed(service, operation):
            raise ReadOnlyViolation(f"blocked AWS call outside the allowlist: {service}.{operation}")
        client_region = region or self.home_region
        record_region = "global" if service in GLOBAL_SERVICES else client_region
        cache_key = json.dumps([service, record_region, operation, params], sort_keys=True, default=str)

        record = self._cache.get(cache_key)
        if record is None:
            record = self._execute(service, operation, client_region, record_region, paginate, params)
            self._cache[cache_key] = record
        if self.current_control and self.current_control not in record.controls:
            record.controls.append(self.current_control)
        if not record.ok:
            raise AwsCallError(service, operation, record.error_code or "Error", record.error_message or "")
        return record.response

    def _execute(
        self,
        service: str,
        operation: str,
        client_region: str,
        record_region: str,
        paginate: bool,
        params: dict[str, Any],
    ) -> CallRecord:
        started = time.monotonic()
        called_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        record = CallRecord(
            number=len(self.calls) + 1,
            service=service,
            region=record_region,
            operation=operation,
            params=dict(params),
            called_at=called_at,
            duration_ms=0,
            ok=True,
        )
        try:
            client = self.factory.client(service, client_region)
            if paginate and client.can_paginate(operation):
                response = client.get_paginator(operation).paginate(**params).build_full_result()
            else:
                response = getattr(client, operation)(**params)
            record.response = sanitize(response)
        except ReadOnlyViolation:
            raise
        except ClientError as exc:
            error = exc.response.get("Error", {})
            record.ok = False
            record.error_code = error.get("Code", "ClientError")
            record.error_message = error.get("Message", str(exc))
        except (BotoCoreError, NotImplementedError) as exc:
            record.ok = False
            record.error_code = type(exc).__name__
            record.error_message = str(exc) or type(exc).__name__
        record.duration_ms = int((time.monotonic() - started) * 1000)
        self.calls.append(record)
        return record

    def evidence_for(self, control_id: str) -> list[str]:
        return [c.evidence_file for c in self.calls if control_id in c.controls]

    def each_region(self, fn: Callable[[str], list[Item]]) -> list[Item]:
        """Run ``fn`` for every scanned region, turning AWS errors into ERROR items."""
        items: list[Item] = []
        for region in self.regions:
            try:
                items.extend(fn(region))
            except AwsCallError as exc:
                items.append(error_item(exc, region=region))
        return items


def error_item(exc: AwsCallError, region: str = "global", resource: str | None = None) -> Item:
    return Item(
        Status.ERROR,
        resource or f"{exc.service}:{exc.operation}",
        f"{exc.code}: {exc.message}" if exc.message else exc.code,
        region,
    )
