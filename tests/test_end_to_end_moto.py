"""Full run against moto, an in-memory fake of AWS, with a deliberately weak setup."""

import json

import boto3
from moto import mock_aws

from aws_evidence_collector.cli import main

REGION = "eu-west-1"


def build_weak_account():
    ec2 = boto3.client("ec2", region_name=REGION)
    sg = ec2.create_security_group(GroupName="admin", Description="too open")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
    )
    ec2.create_volume(Size=8, AvailabilityZone=f"{REGION}a")
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, MetadataOptions={"HttpTokens": "optional"})

    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="aec-demo-data", CreateBucketConfiguration={"LocationConstraint": REGION})

    rds = boto3.client("rds", region_name=REGION)
    rds.create_db_instance(
        DBInstanceIdentifier="demo-db",
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        MasterUsername="demo",
        MasterUserPassword="not-a-real-password-1",
        AllocatedStorage=20,
        PubliclyAccessible=True,
        StorageEncrypted=False,
        BackupRetentionPeriod=0,
    )

    iam = boto3.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Example-Passw0rd!")
    iam.create_access_key(UserName="alice")
    iam.attach_user_policy(UserName="alice", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")

    lam = boto3.client("lambda", region_name=REGION)
    role = iam.create_role(RoleName="fn", AssumeRolePolicyDocument="{}")["Role"]["Arn"]
    lam.create_function(
        FunctionName="legacy",
        Runtime="python3.8",
        Role=role,
        Handler="x.handler",
        Code={"ZipFile": b"PK\x05\x06" + b"\x00" * 18},
        Environment={"Variables": {"DB_PASSWORD": "super-secret-value"}},
    )


def test_full_run(tmp_path, aws_env):
    out = tmp_path / "evidence"
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        build_weak_account()
        code = main(["--region", REGION, "-o", str(out), "--fail-on", "fail", "-q"])
    assert code == 1  # failures found

    results = {c["id"]: c for c in json.loads((out / "results.json").read_text())["controls"]}
    assert len(results) == 36
    for control_id in (
        "FW-01",
        "SC-02",
        "SC-05",
        "SC-06",
        "SC-07",
        "SC-08",
        "UA-04",
        "UA-08",
        "SU-05",
        "BK-03",
    ):
        assert results[control_id]["status"] == "FAIL", control_id
    assert "RDP (3389)" in json.dumps(results["FW-01"]["items"])

    # Every raw file was made by an allowlisted read call, and the Lambda secret never reached disk.
    everything = "".join(p.read_text() for p in out.rglob("*") if p.is_file())
    assert "super-secret-value" not in everything
    assert "not-a-real-password-1" not in everything
    for raw in (out / "raw").iterdir():
        assert json.loads(raw.read_text())["operation"].startswith(
            ("describe_", "list_", "get_", "batch_get_")
        )

    # moto doesn't implement every API. Those must show as ERROR, not crash the run.
    statuses = {c["status"] for c in results.values()}
    assert statuses <= {"PASS", "FAIL", "INFO", "ERROR"}
