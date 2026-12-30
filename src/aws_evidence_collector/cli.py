"""Command line entry point: ``aws-evidence-collector``."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aws_evidence_collector import __version__
from aws_evidence_collector.collector import AwsCallError, Boto3ClientFactory, Collector
from aws_evidence_collector.controls import all_controls
from aws_evidence_collector.models import Status
from aws_evidence_collector.report import totals, write_evidence, zip_folder
from aws_evidence_collector.runner import UnknownControl, run_controls, select_controls

EXIT_OK, EXIT_FAILED, EXIT_SETUP = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aws-evidence-collector",
        description="Collect read-only AWS evidence for security controls and write an evidence folder.",
    )
    p.add_argument("--profile", help="AWS CLI profile to use (for example an SSO profile)")
    p.add_argument(
        "--region",
        action="append",
        dest="regions",
        metavar="REGION",
        help="region to scan; repeat for more. Default: the profile's region",
    )
    p.add_argument("--all-regions", action="store_true", help="scan every region enabled for the account")
    p.add_argument(
        "--output",
        "-o",
        metavar="DIR",
        help="evidence folder to create. Default: evidence-<account>-<UTC time>",
    )
    p.add_argument(
        "--controls",
        metavar="IDS",
        help="only these controls, comma separated (IDs or prefixes like FW,UA-0)",
    )
    p.add_argument("--skip", metavar="IDS", help="skip these controls, comma separated")
    p.add_argument("--zip", action="store_true", help="also write a .zip of the evidence folder")
    p.add_argument(
        "--fail-on",
        choices=["fail", "error", "never"],
        default="never",
        help="exit with 1 when any control is FAIL (fail) or FAIL/ERROR (error). Default: never",
    )
    p.add_argument("--list-controls", action="store_true", help="list the controls and exit")
    p.add_argument("--quiet", "-q", action="store_true", help="only print the summary line")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _split(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def list_controls() -> None:
    controls = all_controls()
    width = max(len(c.area) for c in controls)
    for c in controls:
        print(f"{c.id}  {c.area:<{width}}  {c.title}")
    print(f"\n{len(controls)} controls.")


def print_table(results: list[Any]) -> None:
    rows = [(r.control.id, r.status.value, r.control.area, r.control.title, r.counts()) for r in results]
    width = max(len(r[2]) for r in rows)
    print(f"{'ID':<6} {'STATUS':<6} {'AREA':<{width}}  {'P/F/I/E':<11} CONTROL")
    for cid, status, area, title, n in rows:
        counts = f"{n['PASS']}/{n['FAIL']}/{n['INFO']}/{n['ERROR']}"
        print(f"{cid:<6} {status:<6} {area:<{width}}  {counts:<11} {title}")


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None, factory: Any = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_controls:
        list_controls()
        return EXIT_OK
    try:
        controls = select_controls(_split(args.controls), _split(args.skip))
    except UnknownControl as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_SETUP
    if not controls:
        print("error: no controls selected", file=sys.stderr)
        return EXIT_SETUP

    regions = list(dict.fromkeys(args.regions or []))
    if factory is None:
        import boto3
        from botocore.exceptions import BotoCoreError

        try:
            session = boto3.Session(profile_name=args.profile)
        except BotoCoreError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_SETUP
        if not regions and session.region_name:
            regions = [session.region_name]
        factory = Boto3ClientFactory(session)
    if not regions:
        print("error: no region. Use --region or set one in your AWS profile.", file=sys.stderr)
        return EXIT_SETUP

    started = now()
    collector = Collector(factory, regions)
    collector.current_control = "setup"
    try:
        identity = collector.call("sts", "get_caller_identity")
    except AwsCallError as exc:
        print(
            f"error: can't read the caller identity, check your credentials ({exc.code}: {exc.message})",
            file=sys.stderr,
        )
        return EXIT_SETUP
    collector.account_id = identity.get("Account", "unknown")
    collector.caller_arn = identity.get("Arn", "unknown")
    alias = ""
    try:
        aliases = collector.call("iam", "list_account_aliases").get("AccountAliases", [])
        alias = aliases[0] if aliases else ""
    except AwsCallError:
        pass
    if args.all_regions:
        try:
            data = collector.call("ec2", "describe_regions")
            collector.regions = sorted(r["RegionName"] for r in data.get("Regions", []))
        except AwsCallError as exc:
            print(f"error: can't list regions ({exc.code})", file=sys.stderr)
            return EXIT_SETUP
    collector.current_control = None

    if not args.quiet:
        print(f"Account {collector.account_id} as {collector.caller_arn}")
        print(f"Regions: {', '.join(collector.regions)}. Running {len(controls)} control(s), read-only.\n")

    def progress(control):
        if not args.quiet:
            print(f"  {control.id} {control.title}", file=sys.stderr)

    results = run_controls(collector, controls, progress=progress)
    meta = {
        "account_id": collector.account_id,
        "account_alias": alias,
        "caller_arn": collector.caller_arn,
        "regions": collector.regions,
        "started_at": started,
        "finished_at": now(),
        "profile": args.profile,
    }
    stamp = meta["finished_at"].replace("-", "").replace(":", "")
    out_dir = Path(args.output or f"evidence-{collector.account_id}-{stamp}")
    write_evidence(out_dir, collector, results, meta)
    archive = zip_folder(out_dir) if args.zip else None

    t = totals(results)
    if not args.quiet:
        print()
        print_table(results)
        print()
    print(
        f"{len(results)} controls: {t['PASS']} pass, {t['FAIL']} fail, {t['INFO']} info, {t['ERROR']} error. "
        f"{len(collector.calls)} AWS calls. Evidence in {out_dir}" + (f" and {archive}" if archive else "")
    )

    if args.fail_on == "fail" and t[Status.FAIL.value]:
        return EXIT_FAILED
    if args.fail_on == "error" and (t[Status.FAIL.value] or t[Status.ERROR.value]):
        return EXIT_FAILED
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
