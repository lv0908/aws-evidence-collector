from __future__ import annotations

from typing import Any

import pytest
from botocore.exceptions import ClientError

from aws_evidence_collector.collector import Collector

ACCOUNT = "123456789012"


def client_error(code: str, message: str = "") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message or code}}, "Operation")


class FakeClient:
    def __init__(self, aws: FakeAws, service: str, region: str) -> None:
        self._aws, self._service, self._region = aws, service, region

    def can_paginate(self, operation: str) -> bool:
        return False

    def __getattr__(self, operation: str):
        def call(**params: Any) -> Any:
            self._aws.log.append((self._service, self._region, operation, params))
            responses = self._aws.responses
            value = responses.get(
                (self._service, operation, self._region), responses.get((self._service, operation), {})
            )
            if callable(value):
                value = value(region=self._region, **params)
            if isinstance(value, Exception):
                raise value
            return value

        return call


class FakeAws:
    """Client factory that answers from a dict of canned responses.

    Keys are (service, operation) or (service, operation, region). Values are a
    response dict, an exception to raise, or a callable(region=..., **params).
    Anything not listed returns an empty dict."""

    def __init__(self, responses: dict | None = None) -> None:
        self.responses = responses or {}
        self.log: list[tuple] = []

    def client(self, service: str, region: str) -> FakeClient:
        return FakeClient(self, service, region)


@pytest.fixture
def make_collector():
    def build(responses: dict | None = None, regions: list[str] | None = None) -> Collector:
        c = Collector(FakeAws(responses), regions or ["eu-west-1"], account_id=ACCOUNT, caller_arn="arn:test")
        return c

    return build


@pytest.fixture
def aws_env(monkeypatch):
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": "eu-west-1",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
