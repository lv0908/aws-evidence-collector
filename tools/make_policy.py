"""Rewrite iam/evidence-collector-readonly.json from the allowlist.

Run from the repository root:  python tools/make_policy.py
"""

import json
from pathlib import Path

from aws_evidence_collector.allowlist import iam_actions

POLICY = Path(__file__).resolve().parents[1] / "iam" / "evidence-collector-readonly.json"

policy = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AwsEvidenceCollectorReadOnly",
            "Effect": "Allow",
            "Action": iam_actions(),
            "Resource": "*",
        }
    ],
}
POLICY.write_text(json.dumps(policy, indent=2) + "\n")
print(f"{len(iam_actions())} actions written to {POLICY.name}")
