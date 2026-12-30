"""User access control: root account, IAM users, MFA, keys, password policy."""

from __future__ import annotations

import csv
import io

from aws_evidence_collector.collector import AwsCallError, Collector, error_item
from aws_evidence_collector.controls import helpers as h
from aws_evidence_collector.controls.registry import control
from aws_evidence_collector.models import USER_ACCESS, Item, Status

KEY_MAX_AGE_DAYS = 90
ROOT_RECENT_DAYS = 90
MIN_PASSWORD_LENGTH = 12
ADMIN_POLICIES = {"AdministratorAccess"}


@control(
    "UA-01",
    "Root user has MFA",
    USER_ACCESS,
    "The account root user has multi-factor authentication turned on.",
    "Sign in as root and add an MFA device (a hardware key or authenticator app).",
)
def root_mfa(c: Collector) -> list[Item]:
    summary = h.account_summary(c)
    if summary.get("AccountMFAEnabled") == 1:
        return [Item(Status.PASS, "root user", "MFA is on")]
    return [Item(Status.FAIL, "root user", "MFA is off")]


@control(
    "UA-02",
    "Root user has no access keys",
    USER_ACCESS,
    "The root user has no access keys. Root keys can't be limited by IAM policy.",
    "Delete the root access keys and use roles or IAM Identity Center for programmatic access.",
)
def root_keys(c: Collector) -> list[Item]:
    summary = h.account_summary(c)
    if summary.get("AccountAccessKeysPresent", 0):
        return [Item(Status.FAIL, "root user", "root access keys exist")]
    return [Item(Status.PASS, "root user", "no root access keys")]


def credential_report(c: Collector) -> list[dict] | None:
    """Rows of the IAM credential report, or None if no report has been generated.

    The tool never generates the report itself (that is a write call)."""
    if "credential_report" not in c.memo:
        try:
            data = c.call("iam", "get_credential_report")
            c.memo["credential_report"] = list(csv.DictReader(io.StringIO(data.get("Content", ""))))
        except AwsCallError as exc:
            if exc.code not in ("ReportNotPresent", "ReportExpired", "ReportInProgress"):
                raise
            c.memo["credential_report"] = None
    return c.memo["credential_report"]


@control(
    "UA-03",
    "Root user is not used day to day",
    USER_ACCESS,
    "Reads the IAM credential report for the last time the root password or root keys "
    "were used. Use in the last 90 days is reported for review.",
    "Use root only for the few tasks that need it, and record why. Use named roles for everything else.",
)
def root_usage(c: Collector) -> list[Item]:
    rows = credential_report(c)
    if rows is None:
        return [
            Item(
                Status.INFO,
                "credential report",
                "no current credential report. Run 'aws iam generate-credential-report' "
                "and collect again (this tool doesn't generate it, because that is a write call)",
            )
        ]
    root = next((r for r in rows if r.get("user") == "<root_account>"), None)
    if root is None:
        return [Item(Status.INFO, "root user", "root row not found in credential report")]
    uses = {
        "password": root.get("password_last_used"),
        "access key 1": root.get("access_key_1_last_used_date"),
        "access key 2": root.get("access_key_2_last_used_date"),
    }
    recent = []
    for what, when in uses.items():
        days = h.days_since(when)
        if days is not None and days <= ROOT_RECENT_DAYS:
            recent.append(f"{what} used {days} day(s) ago ({when})")
    if recent:
        return [Item(Status.INFO, "root user", "; ".join(recent) + ". Confirm each use was needed")]
    return [Item(Status.PASS, "root user", f"not used in the last {ROOT_RECENT_DAYS} days")]


def _per_user(c: Collector, check) -> list[Item]:
    try:
        users = h.iam_users(c)
    except AwsCallError as exc:
        return [error_item(exc)]
    items = []
    for user in users:
        try:
            items.extend(check(user))
        except AwsCallError as exc:
            items.append(error_item(exc, resource=f"user {user['UserName']}"))
    return items


@control(
    "UA-04",
    "IAM users with a console password have MFA",
    USER_ACCESS,
    "Every IAM user who can sign in to the console has an MFA device.",
    "Add MFA for each user, or move people to IAM Identity Center and remove their IAM users.",
)
def console_mfa(c: Collector) -> list[Item]:
    def check(user: dict) -> list[Item]:
        name = user["UserName"]
        if not h.has_console_password(c, name):
            return []
        if h.mfa_devices(c, name):
            return [Item(Status.PASS, f"user {name}", "console password with MFA")]
        return [Item(Status.FAIL, f"user {name}", "console password without MFA")]

    items = _per_user(c, check)
    return items or [Item(Status.PASS, "iam users", "no IAM users with a console password")]


@control(
    "UA-05",
    "IAM user access keys are rotated and in use",
    USER_ACCESS,
    f"Active access keys are younger than {KEY_MAX_AGE_DAYS} days and have been used in "
    f"the last {KEY_MAX_AGE_DAYS} days. Every active key is listed so long-lived keys "
    "can be reviewed.",
    "Rotate old keys, delete unused ones, and prefer roles or IAM Identity Center over long-lived keys.",
)
def access_keys(c: Collector) -> list[Item]:
    def check(user: dict) -> list[Item]:
        name = user["UserName"]
        keys = c.call("iam", "list_access_keys", UserName=name, paginate=True)
        items = []
        for key in keys.get("AccessKeyMetadata", []):
            if key.get("Status") != "Active":
                continue
            key_id = key["AccessKeyId"]
            age = h.days_since(key.get("CreateDate"))
            last = c.call("iam", "get_access_key_last_used", AccessKeyId=key_id)
            last_used = last.get("AccessKeyLastUsed", {}).get("LastUsedDate")
            idle = h.days_since(last_used)
            label = f"user {name} key {h.mask_key(key_id)}"
            problems = []
            if age is not None and age > KEY_MAX_AGE_DAYS:
                problems.append(f"{age} days old")
            if last_used is None:
                problems.append("never used")
            elif idle is not None and idle > KEY_MAX_AGE_DAYS:
                problems.append(f"last used {idle} days ago")
            if problems:
                items.append(Item(Status.FAIL, label, ", ".join(problems)))
            else:
                used = f"last used {idle} day(s) ago" if idle is not None else "used"
                items.append(Item(Status.INFO, label, f"active, {age} day(s) old, {used}"))
        return items

    items = _per_user(c, check)
    return items or [Item(Status.PASS, "iam users", "no active IAM user access keys")]


@control(
    "UA-06",
    "People sign in through IAM Identity Center",
    USER_ACCESS,
    "Looks for an IAM Identity Center instance in the scanned regions and counts IAM "
    "users, since central sign-in with short-lived credentials is easier to control and "
    "review than IAM users.",
    "Set up IAM Identity Center with your identity provider and move people off IAM users.",
)
def identity_center(c: Collector) -> list[Item]:
    items = []
    found = []
    for region in c.regions:
        try:
            data = c.call("sso-admin", "list_instances", region=region)
            for inst in data.get("Instances", []):
                found.append(inst.get("InstanceArn", "?"))
                items.append(
                    Item(
                        Status.PASS,
                        inst.get("InstanceArn", "instance"),
                        "IAM Identity Center instance",
                        region,
                    )
                )
        except AwsCallError as exc:
            items.append(error_item(exc, region=region))
    try:
        users = h.iam_users(c)
        detail = f"{len(users)} IAM user(s) in the account"
        items.append(Item(Status.INFO, "iam users", detail))
    except AwsCallError as exc:
        items.append(error_item(exc))
    if not found:
        items.append(
            Item(
                Status.INFO,
                "IAM Identity Center",
                "no instance found in the scanned regions (it may be in another region or "
                "managed from an AWS Organizations management account)",
            )
        )
    return items


@control(
    "UA-07",
    "Password policy meets the minimum length",
    USER_ACCESS,
    f"If any IAM user has a console password, the account password policy requires at "
    f"least {MIN_PASSWORD_LENGTH} characters.",
    f"Set an account password policy with a minimum length of {MIN_PASSWORD_LENGTH} or more.",
)
def password_policy(c: Collector) -> list[Item]:
    console_users = []
    for user in h.iam_users(c):
        if h.has_console_password(c, user["UserName"]):
            console_users.append(user["UserName"])
    try:
        policy = c.call("iam", "get_account_password_policy").get("PasswordPolicy", {})
    except AwsCallError as exc:
        if not h.is_missing(exc):
            raise
        policy = None
    if not console_users:
        detail = "no IAM users with a console password, so the policy is not used"
        return [Item(Status.INFO, "password policy", detail)]
    if policy is None:
        return [Item(Status.FAIL, "password policy", f"no policy set, {len(console_users)} console user(s)")]
    length = policy.get("MinimumPasswordLength", 0)
    if length >= MIN_PASSWORD_LENGTH:
        return [Item(Status.PASS, "password policy", f"minimum length {length}")]
    return [Item(Status.FAIL, "password policy", f"minimum length {length}, below {MIN_PASSWORD_LENGTH}")]


@control(
    "UA-08",
    "No IAM user has admin rights attached directly",
    USER_ACCESS,
    "No IAM user has the AdministratorAccess managed policy attached to them directly.",
    "Give admin rights through a role or Identity Center permission set that people assume when needed.",
)
def direct_admin(c: Collector) -> list[Item]:
    def check(user: dict) -> list[Item]:
        name = user["UserName"]
        data = c.call("iam", "list_attached_user_policies", UserName=name, paginate=True)
        admin = [
            p["PolicyName"] for p in data.get("AttachedPolicies", []) if p.get("PolicyName") in ADMIN_POLICIES
        ]
        if admin:
            return [Item(Status.FAIL, f"user {name}", "attached: " + ", ".join(admin))]
        return [Item(Status.PASS, f"user {name}", "no admin policy attached directly")]

    items = _per_user(c, check)
    return items or [Item(Status.PASS, "iam users", "no IAM users")]
