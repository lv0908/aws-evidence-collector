import boto3
import pytest
from moto import mock_aws

from aws_evidence_collector.collector import (
    REDACTED,
    AwsCallError,
    Collector,
    ReadOnlyViolation,
    cli_equivalent,
    install_guard,
    sanitize,
)
from tests.conftest import FakeAws, client_error


def test_blocks_operations_outside_the_allowlist(make_collector):
    c = make_collector()
    for service, op in [
        ("s3", "delete_bucket"),
        ("ec2", "run_instances"),
        ("secretsmanager", "get_secret_value"),
        ("ssm", "get_parameter"),
        ("ec2", "describe_instance_attribute"),
    ]:
        with pytest.raises(ReadOnlyViolation):
            c.call(service, op)
    assert c.factory.log == []  # nothing reached a client
    assert c.calls == []


def test_botocore_hook_blocks_write_calls_on_real_clients(aws_env):
    with mock_aws():
        s3 = install_guard(boto3.client("s3", region_name="eu-west-1"), "s3")
        with pytest.raises(ReadOnlyViolation):
            s3.create_bucket(Bucket="should-not-exist")
        s3.list_buckets()  # allowlisted reads still work
        raw = boto3.client("s3", region_name="eu-west-1")
        assert raw.list_buckets()["Buckets"] == []


def test_same_call_is_made_once_and_shared(make_collector):
    c = make_collector({("ec2", "describe_vpcs"): {"Vpcs": []}})
    c.current_control = "A"
    c.call("ec2", "describe_vpcs", region="eu-west-1")
    c.current_control = "B"
    c.call("ec2", "describe_vpcs", region="eu-west-1")
    assert len(c.factory.log) == 1
    assert c.calls[0].controls == ["A", "B"]
    assert c.evidence_for("B") == ["raw/0001_ec2_eu-west-1_describe_vpcs.json"]


def test_errors_are_recorded_and_raised(make_collector):
    c = make_collector({("iam", "get_account_summary"): client_error("AccessDenied", "nope")})
    with pytest.raises(AwsCallError) as exc:
        c.call("iam", "get_account_summary")
    assert exc.value.code == "AccessDenied"
    record = c.calls[0]
    assert not record.ok and record.region == "global"
    assert record.to_dict()["error"] == {"code": "AccessDenied", "message": "nope"}


def test_not_implemented_becomes_an_error_record(make_collector):
    def boom(**_):
        raise NotImplementedError("not in moto")

    c = make_collector({("ssm", "describe_instance_information"): boom})
    with pytest.raises(AwsCallError):
        c.call("ssm", "describe_instance_information")


def test_sanitize_removes_secret_values():
    response = {
        "ResponseMetadata": {"RequestId": "x"},
        "Functions": [
            {"FunctionName": "f", "Environment": {"Variables": {"DB_PASSWORD": "hunter2", "MODE": "prod"}}}
        ],
        "UserData": "IyEvYmluL2Jhc2g=",
    }
    clean = sanitize(response)
    assert "ResponseMetadata" not in clean
    assert clean["Functions"][0]["Environment"]["Variables"] == {"DB_PASSWORD": REDACTED, "MODE": REDACTED}
    assert clean["UserData"] == REDACTED
    assert (
        response["Functions"][0]["Environment"]["Variables"]["DB_PASSWORD"] == "hunter2"
    )  # original untouched


def test_lambda_env_values_never_reach_the_evidence(make_collector):
    c = make_collector(
        {
            ("lambda", "list_functions"): {
                "Functions": [
                    {
                        "FunctionName": "f",
                        "Runtime": "python3.12",
                        "Environment": {"Variables": {"API_KEY": "secret-value"}},
                    }
                ]
            }
        }
    )
    c.call("lambda", "list_functions", region="eu-west-1")
    assert "secret-value" not in str(c.calls[0].to_dict())


def test_cli_equivalent():
    assert cli_equivalent("s3", "get_bucket_policy", {"Bucket": "my-bucket"}, "eu-west-1") == (
        "aws s3api get-bucket-policy --bucket my-bucket --region eu-west-1"
    )
    assert cli_equivalent("iam", "list_users", {}, "global") == "aws iam list-users"
    text = cli_equivalent("cloudtrail", "describe_trails", {"includeShadowTrails": True}, "eu-west-1")
    assert "--include-shadow-trails" in text
    assert "'[" in cli_equivalent("ssm", "x_y", {"Filters": [{"Key": "a b"}]}, "global")


def test_needs_a_region():
    with pytest.raises(ValueError):
        Collector(FakeAws(), [])
