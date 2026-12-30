"""The read-only promise: these tests fail the build if code calls anything
outside the allowlist, or if the allowlist itself grows a write or secret call."""

import ast
import json
import pathlib

import botocore.session
import pytest
from botocore import xform_name

from aws_evidence_collector.allowlist import ALLOWED_OPERATIONS, NEVER_ALLOWED, READ_PREFIXES, iam_actions

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "aws_evidence_collector"
POLICY = ROOT / "iam" / "evidence-collector-readonly.json"

ALL_OPS = [(svc, op) for svc, ops in ALLOWED_OPERATIONS.items() for op in ops]


@pytest.mark.parametrize("service,operation", ALL_OPS)
def test_allowlisted_operations_are_reads(service, operation):
    assert operation.startswith(READ_PREFIXES), f"{service}.{operation} is not a read call"


@pytest.mark.parametrize("service,operation", ALL_OPS)
def test_allowlisted_operations_exist_in_botocore(service, operation):
    model = botocore.session.get_session().get_service_model(service)
    names = {xform_name(n) for n in model.operation_names}
    assert operation in names, f"{service}.{operation} is not a real operation"


def test_secret_reading_operations_are_never_allowed():
    for service, ops in NEVER_ALLOWED.items():
        clash = ops & set(ALLOWED_OPERATIONS.get(service, {}))
        assert not clash, f"{service}: {clash} must not be allowlisted"


def test_iam_policy_matches_allowlist():
    policy = json.loads(POLICY.read_text())
    actions = sorted(a for st in policy["Statement"] for a in st["Action"])
    assert actions == iam_actions()
    assert all(st["Effect"] == "Allow" for st in policy["Statement"])
    for action in actions:
        verb = action.split(":", 1)[1]
        assert verb.startswith(("Describe", "List", "Get", "BatchGet")), action


def _call_sites():
    """Every ``<something>.call(...)`` in the source, as (file, node)."""
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "call"
            ):
                yield path, node


def test_source_only_calls_allowlisted_operations():
    seen = set()
    for path, node in _call_sites():
        if path.name == "collector.py":
            continue  # the method definition's own internals
        assert len(node.args) >= 2, f"{path.name}:{node.lineno} call() needs service and operation"
        service, operation = node.args[0], node.args[1]
        assert isinstance(service, ast.Constant) and isinstance(operation, ast.Constant), (
            f"{path.name}:{node.lineno} service and operation must be string literals, "
            "so this test can check them"
        )
        assert operation.value in ALLOWED_OPERATIONS.get(service.value, {}), (
            f"{path.name}:{node.lineno} {service.value}.{operation.value} is not allowlisted"
        )
        seen.add((service.value, operation.value))
    assert seen, "no AWS calls found, the scan is broken"
    unused = set(ALL_OPS) - seen
    assert not unused, f"allowlisted but never used, remove them: {sorted(unused)}"


def test_no_direct_boto3_use_outside_collector():
    for path in SRC.rglob("*.py"):
        if path.name in ("collector.py", "cli.py"):
            continue
        text = path.read_text()
        assert "import boto3" not in text and ".client(" not in text, f"{path.name} must use Collector.call"
