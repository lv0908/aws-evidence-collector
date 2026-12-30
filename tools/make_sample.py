"""Rebuild docs/sample: a full run against moto (an in-memory fake of AWS)
with the deliberately weak setup used by the end-to-end test.

Run from the repository root:  python tools/make_sample.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

from moto import mock_aws

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aws_evidence_collector.cli import main  # noqa: E402
from aws_evidence_collector.report import sha256, write_json  # noqa: E402
from tests.test_end_to_end_moto import build_weak_account  # noqa: E402

TARGET = ROOT / "docs" / "sample"


def main_() -> None:
    os.environ.update(
        AWS_ACCESS_KEY_ID="testing",
        AWS_SECRET_ACCESS_KEY="testing",  # noqa: S106 - moto's fake credentials
        AWS_DEFAULT_REGION="eu-west-1",
    )
    os.environ.pop("AWS_PROFILE", None)
    if TARGET.exists():
        shutil.rmtree(TARGET)
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        build_weak_account()
        main(["--region", "eu-west-1", "-o", str(TARGET), "-q"])
    # Make times stable so the sample only changes when the output format does.
    for path in TARGET.rglob("*"):
        if path.is_file():
            text = path.read_text()
            text = re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", "2026-12-30T09:00:00Z", text)
            text = re.sub(r"\s+\d+ms  ", "     12ms  ", text)
            path.write_text(text)
    manifest = json.loads((TARGET / "manifest.json").read_text())
    manifest["files"] = {name: sha256(TARGET / name) for name in manifest["files"]}
    write_json(TARGET / "manifest.json", manifest)
    print(f"sample written to {TARGET.relative_to(ROOT)}")


if __name__ == "__main__":
    main_()
