import csv
import hashlib
import json
import zipfile

import pytest

from aws_evidence_collector.cli import main
from aws_evidence_collector.runner import UnknownControl, select_controls
from tests.conftest import ACCOUNT, FakeAws, client_error

IDENTITY = {
    ("sts", "get_caller_identity"): {
        "Account": ACCOUNT,
        "Arn": "arn:aws:sts::123456789012:assumed-role/Audit/me",
    }
}
OPEN_SG = {
    ("ec2", "describe_security_groups"): {
        "SecurityGroups": [
            {
                "GroupId": "sg-1",
                "GroupName": "<script>alert(1)</script>",
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                ],
            }
        ]
    }
}


def run_cli(tmp_path, responses, *args):
    out = tmp_path / "evidence"
    code = main(
        ["--region", "eu-west-1", "-o", str(out), "-q", *args], factory=FakeAws({**IDENTITY, **responses})
    )
    return code, out


def test_evidence_folder_layout(tmp_path):
    code, out = run_cli(tmp_path, OPEN_SG, "--controls", "FW")
    assert code == 0
    for name in (
        "summary.md",
        "summary.html",
        "results.csv",
        "results.json",
        "commands-run.log",
        "manifest.json",
    ):
        assert (out / name).is_file(), name
    assert sorted(p.name for p in (out / "controls").iterdir()) == [
        "FW-01.json",
        "FW-01.md",
        "FW-02.json",
        "FW-02.md",
        "FW-03.json",
        "FW-03.md",
    ]
    fw01 = json.loads((out / "controls" / "FW-01.json").read_text())
    assert fw01["status"] == "FAIL"
    raw = fw01["evidence"][0]
    assert json.loads((out / raw).read_text())["operation"] == "describe_security_groups"


def test_manifest_hashes_every_file(tmp_path):
    _, out = run_cli(tmp_path, OPEN_SG, "--controls", "FW-01")
    manifest = json.loads((out / "manifest.json").read_text())
    files = {str(p.relative_to(out)) for p in out.rglob("*") if p.is_file() and p.name != "manifest.json"}
    assert set(manifest["files"]) == files
    for name, digest in manifest["files"].items():
        assert hashlib.sha256((out / name).read_bytes()).hexdigest() == digest
    assert manifest["meta"]["account_id"] == ACCOUNT


def test_commands_log_lists_every_call(tmp_path):
    _, out = run_cli(tmp_path, OPEN_SG, "--controls", "FW-01")
    lines = [
        line
        for line in (out / "commands-run.log").read_text().splitlines()
        if line and not line.startswith("#")
    ]
    assert len(lines) == 3  # sts, iam aliases, ec2
    assert "aws ec2 describe-security-groups --region eu-west-1" in lines[2]


def test_html_escapes_aws_data(tmp_path):
    _, out = run_cli(tmp_path, OPEN_SG, "--controls", "FW-01")
    page = (out / "summary.html").read_text()
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_csv_has_a_row_per_item(tmp_path):
    _, out = run_cli(tmp_path, OPEN_SG, "--controls", "FW-01")
    rows = list(csv.DictReader((out / "results.csv").open()))
    assert rows[0]["control_id"] == "FW-01" and rows[0]["item_status"] == "FAIL"


def test_summary_has_disclaimer_and_failed_items(tmp_path):
    _, out = run_cli(tmp_path, OPEN_SG, "--controls", "FW-01")
    text = (out / "summary.md").read_text()
    assert "not an official Cyber Essentials tool" in text
    assert "| FW-01 | eu-west-1 |" in text


def test_fail_on(tmp_path):
    assert run_cli(tmp_path, OPEN_SG, "--controls", "FW-01", "--fail-on", "fail")[0] == 1
    assert run_cli(tmp_path, {}, "--controls", "FW-01", "--fail-on", "fail")[0] == 0
    denied = {("ec2", "describe_security_groups"): client_error("AccessDenied")}
    assert run_cli(tmp_path, denied, "--controls", "FW-01", "--fail-on", "fail")[0] == 0
    assert run_cli(tmp_path, denied, "--controls", "FW-01", "--fail-on", "error")[0] == 1


def test_zip(tmp_path):
    _, out = run_cli(tmp_path, OPEN_SG, "--controls", "FW-01", "--zip")
    with zipfile.ZipFile(out.with_suffix(".zip")) as zf:
        assert "evidence/summary.md" in zf.namelist()


def test_bad_credentials_exit_2(tmp_path, capsys):
    code = main(
        ["--region", "eu-west-1", "-o", str(tmp_path / "x")],
        factory=FakeAws({("sts", "get_caller_identity"): client_error("ExpiredToken", "expired")}),
    )
    assert code == 2
    assert "ExpiredToken" in capsys.readouterr().err


def test_all_regions(tmp_path):
    regions = {
        ("ec2", "describe_regions"): {"Regions": [{"RegionName": "eu-west-2"}, {"RegionName": "eu-west-1"}]}
    }
    _, out = run_cli(tmp_path, regions, "--controls", "MP-01", "--all-regions")
    assert json.loads((out / "results.json").read_text())["meta"]["regions"] == ["eu-west-1", "eu-west-2"]


def test_list_controls(capsys):
    assert main(["--list-controls"]) == 0
    text = capsys.readouterr().out
    assert "FW-01" in text and "36 controls." in text


def test_select_controls():
    assert [c.id for c in select_controls(["fw-01", "UA-0"])][:2] == ["FW-01", "UA-01"]
    assert all(not c.id.startswith("BK") for c in select_controls(None, ["BK"]))
    with pytest.raises(UnknownControl):
        select_controls(["XX-99"])


def test_unknown_control_exit_2(tmp_path):
    assert main(["--controls", "NOPE", "--region", "eu-west-1"], factory=FakeAws(IDENTITY)) == 2
