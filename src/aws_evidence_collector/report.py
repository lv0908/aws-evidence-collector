"""Writes the evidence folder: raw API responses, per-control reports,
summaries in Markdown, HTML and CSV, the commands-run log and a manifest."""

from __future__ import annotations

import csv
import hashlib
import html
import json
import zipfile
from pathlib import Path
from typing import Any

from aws_evidence_collector import __version__
from aws_evidence_collector.collector import Collector
from aws_evidence_collector.models import AREAS, CYBER_ESSENTIALS_AREAS, ControlResult, Status

DISCLAIMER = (
    "Controls are grouped under the five Cyber Essentials technical areas as a guide, "
    "plus logging and backups. This is not an official Cyber Essentials tool, and a PASS "
    "here is not a certification. Review the raw evidence before relying on a result."
)


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str, ensure_ascii=False) + "\n", encoding="utf-8")


def totals(results: list[ControlResult]) -> dict[str, int]:
    out = {s.value: 0 for s in Status}
    for r in results:
        out[r.status.value] += 1
    return out


def area_rows(results: list[ControlResult]) -> list[dict[str, Any]]:
    rows = []
    for area in AREAS:
        in_area = [r for r in results if r.control.area == area]
        if not in_area:
            continue
        row = {"area": area, "controls": len(in_area), "cyber_essentials": area in CYBER_ESSENTIALS_AREAS}
        row.update(totals(in_area))
        rows.append(row)
    return rows


def _md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def control_markdown(result: ControlResult, meta: dict[str, Any]) -> str:
    c = result.control
    lines = [
        f"# {c.id}: {c.title}",
        "",
        f"- **Area:** {c.area}",
        f"- **Status:** {result.status.value}",
        f"- **Account:** {meta['account_id']}",
        f"- **Collected:** {meta['finished_at']}",
        "",
        "## What is checked",
        "",
        c.description,
        "",
        "## How to fix a FAIL",
        "",
        c.remediation,
        "",
        "## Results",
        "",
        "| Status | Region | Resource | Detail |",
        "|---|---|---|---|",
    ]
    for item in result.items:
        lines.append(f"| {item.status.value} | {item.region} | {_md(item.resource)} | {_md(item.detail)} |")
    if result.error:
        lines += ["", f"Control error: {result.error}"]
    lines += ["", "## Evidence", ""]
    if result.evidence:
        lines += [f"- [{e}](../{e})" for e in result.evidence]
    else:
        lines.append("No AWS calls were made for this control.")
    return "\n".join(lines) + "\n"


def summary_markdown(results: list[ControlResult], meta: dict[str, Any]) -> str:
    t = totals(results)
    lines = [
        "# AWS compliance evidence",
        "",
        f"- **Account:** {meta['account_id']}"
        + (f" ({meta['account_alias']})" if meta.get("account_alias") else ""),
        f"- **Regions:** {', '.join(meta['regions'])}",
        f"- **Collected by:** {meta['caller_arn']}",
        f"- **Started:** {meta['started_at']}",
        f"- **Finished:** {meta['finished_at']}",
        f"- **Tool:** aws-evidence-collector {meta['tool_version']}",
        f"- **AWS calls made:** {meta['calls']} (see [commands-run.log](commands-run.log))",
        "",
        f"**{len(results)} controls:** {t['PASS']} pass, {t['FAIL']} fail, {t['INFO']} info, {t['ERROR']} error.",
        "",
        f"> {DISCLAIMER}",
        "",
        "## By area",
        "",
        "| Area | Controls | Pass | Fail | Info | Error |",
        "|---|---|---|---|---|---|",
    ]
    for row in area_rows(results):
        mark = " (Cyber Essentials)" if row["cyber_essentials"] else " (good practice)"
        lines.append(
            f"| {row['area']}{mark} | {row['controls']} | {row['PASS']} | {row['FAIL']} | {row['INFO']} | {row['ERROR']} |"
        )
    lines += [
        "",
        "## Controls",
        "",
        "| ID | Area | Control | Status | Items (pass / fail / info / error) |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        n = r.counts()
        lines.append(
            f"| [{r.control.id}](controls/{r.control.id}.md) | {r.control.area} | {_md(r.control.title)} | "
            f"**{r.status.value}** | {n['PASS']} / {n['FAIL']} / {n['INFO']} / {n['ERROR']} |"
        )
    failed = [(r, i) for r in results for i in r.items if i.status is Status.FAIL]
    lines += ["", "## Failed items", ""]
    if failed:
        lines += ["| Control | Region | Resource | Detail |", "|---|---|---|---|"]
        for r, i in failed:
            lines.append(f"| {r.control.id} | {i.region} | {_md(i.resource)} | {_md(i.detail)} |")
    else:
        lines.append("None.")
    errors = [(r, i) for r in results for i in r.items if i.status is Status.ERROR]
    if errors:
        lines += [
            "",
            "## Errors (evidence could not be collected)",
            "",
            "| Control | Region | Call | Error |",
            "|---|---|---|---|",
        ]
        for r, i in errors:
            lines.append(f"| {r.control.id} | {i.region} | {_md(i.resource)} | {_md(i.detail)} |")
    return "\n".join(lines) + "\n"


_CSS = """
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:2rem auto;max-width:1200px;padding:0 1rem;color:#1f2328}
h1{margin-bottom:.2rem}h2{margin-top:2rem;border-bottom:1px solid #d0d7de;padding-bottom:.3rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem;font-size:.9rem}
th,td{border:1px solid #d0d7de;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f6f8fa}.meta td:first-child{font-weight:600;width:12rem}
.s{display:inline-block;padding:.05rem .45rem;border-radius:.6rem;font-weight:600;font-size:.8rem;color:#fff}
.PASS{background:#1a7f37}.FAIL{background:#cf222e}.INFO{background:#57606a}.ERROR{background:#9a6700}
.cards{display:flex;gap:.8rem;margin:1rem 0}.card{flex:1;border:1px solid #d0d7de;border-radius:.4rem;padding:.6rem;text-align:center}
.card b{display:block;font-size:1.6rem}.note{background:#f6f8fa;border-left:4px solid #57606a;padding:.6rem;font-size:.9rem}
details{margin:.4rem 0}summary{cursor:pointer}code{font-size:.85rem}
"""


def _badge(status: Status) -> str:
    return f'<span class="s {status.value}">{status.value}</span>'


def summary_html(results: list[ControlResult], meta: dict[str, Any]) -> str:
    e = html.escape
    t = totals(results)
    out = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f"<title>AWS compliance evidence - {e(meta['account_id'])}</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>AWS compliance evidence</h1>",
        '<table class="meta">',
    ]
    account = meta["account_id"] + (f" ({meta['account_alias']})" if meta.get("account_alias") else "")
    for label, value in (
        ("Account", account),
        ("Regions", ", ".join(meta["regions"])),
        ("Collected by", meta["caller_arn"]),
        ("Started", meta["started_at"]),
        ("Finished", meta["finished_at"]),
        ("Tool", f"aws-evidence-collector {meta['tool_version']}"),
        ("AWS calls made", str(meta["calls"])),
    ):
        out.append(f"<tr><td>{e(label)}</td><td>{e(value)}</td></tr>")
    out.append("</table>")
    out.append('<div class="cards">')
    for status in Status:
        out.append(f'<div class="card"><b>{t[status.value]}</b>{_badge(status)}</div>')
    out.append("</div>")
    out.append(f'<p class="note">{e(DISCLAIMER)}</p>')
    out.append(
        "<h2>By area</h2><table><tr><th>Area</th><th>Controls</th><th>Pass</th><th>Fail</th><th>Info</th><th>Error</th></tr>"
    )
    for row in area_rows(results):
        mark = "Cyber Essentials" if row["cyber_essentials"] else "good practice"
        out.append(
            f"<tr><td>{e(row['area'])} <small>({mark})</small></td><td>{row['controls']}</td><td>{row['PASS']}</td>"
            f"<td>{row['FAIL']}</td><td>{row['INFO']}</td><td>{row['ERROR']}</td></tr>"
        )
    out.append(
        "</table><h2>Controls</h2><table><tr><th>ID</th><th>Area</th><th>Control</th><th>Status</th><th>Items</th></tr>"
    )
    for r in results:
        n = r.counts()
        out.append(
            f'<tr><td><a href="#{e(r.control.id)}">{e(r.control.id)}</a></td><td>{e(r.control.area)}</td>'
            f"<td>{e(r.control.title)}</td><td>{_badge(r.status)}</td>"
            f"<td>{n['PASS']} pass, {n['FAIL']} fail, {n['INFO']} info, {n['ERROR']} error</td></tr>"
        )
    out.append("</table><h2>Details</h2>")
    for r in results:
        c = r.control
        out.append(f'<h3 id="{e(c.id)}">{e(c.id)}: {e(c.title)} {_badge(r.status)}</h3>')
        out.append(f"<p>{e(c.description)}</p><p><b>How to fix a FAIL:</b> {e(c.remediation)}</p>")
        out.append("<table><tr><th>Status</th><th>Region</th><th>Resource</th><th>Detail</th></tr>")
        for i in r.items:
            out.append(
                f"<tr><td>{_badge(i.status)}</td><td>{e(i.region)}</td><td>{e(i.resource)}</td><td>{e(i.detail)}</td></tr>"
            )
        out.append("</table>")
        if r.error:
            out.append(f"<p>Control error: {e(r.error)}</p>")
        if r.evidence:
            links = "".join(f'<li><a href="{e(p)}"><code>{e(p)}</code></a></li>' for p in r.evidence)
            out.append(
                f"<details><summary>Evidence ({len(r.evidence)} file(s))</summary><ul>{links}</ul></details>"
            )
    out.append("</body></html>")
    return "\n".join(out) + "\n"


def write_csv(path: Path, results: list[ControlResult]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            ["control_id", "area", "control", "control_status", "item_status", "region", "resource", "detail"]
        )
        for r in results:
            for i in r.items or []:
                writer.writerow(
                    [
                        r.control.id,
                        r.control.area,
                        r.control.title,
                        r.status.value,
                        i.status.value,
                        i.region,
                        i.resource,
                        i.detail,
                    ]
                )
            if not r.items:
                writer.writerow(
                    [r.control.id, r.control.area, r.control.title, r.status.value, "", "", "", r.error or ""]
                )


def commands_log(collector: Collector) -> str:
    lines = [
        "# Every AWS API call made by aws-evidence-collector, in order.",
        "# Columns: call number, UTC time, duration, result, equivalent AWS CLI command, evidence file.",
        "# A result such as NoSuchBucketPolicy or NoSuchPublicAccessBlockConfiguration means the",
        "# setting is not configured. That answer is evidence too and is used by the controls.",
        "",
    ]
    for call in collector.calls:
        result = "OK" if call.ok else f"ERROR:{call.error_code}"
        lines.append(
            f"{call.number:04d}  {call.called_at}  {call.duration_ms:>6}ms  {result}  "
            f"{call.cli_equivalent()}  -> {call.evidence_file}"
        )
    return "\n".join(lines) + "\n"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_evidence(
    out_dir: Path, collector: Collector, results: list[ControlResult], meta: dict[str, Any]
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    meta = dict(meta, tool_version=__version__, calls=len(collector.calls))
    for call in collector.calls:
        write_json(out_dir / call.evidence_file, call.to_dict())
    for r in results:
        write_json(out_dir / "controls" / f"{r.control.id}.json", r.to_dict())
        (out_dir / "controls" / f"{r.control.id}.md").write_text(control_markdown(r, meta), encoding="utf-8")
    write_json(
        out_dir / "results.json",
        {"meta": meta, "totals": totals(results), "controls": [r.to_dict() for r in results]},
    )
    (out_dir / "summary.md").write_text(summary_markdown(results, meta), encoding="utf-8")
    (out_dir / "summary.html").write_text(summary_html(results, meta), encoding="utf-8")
    write_csv(out_dir / "results.csv", results)
    (out_dir / "commands-run.log").write_text(commands_log(collector), encoding="utf-8")
    files = sorted(p for p in out_dir.rglob("*") if p.is_file() and p.name != "manifest.json")
    write_json(
        out_dir / "manifest.json",
        {
            "meta": meta,
            "files": {str(p.relative_to(out_dir)).replace("\\", "/"): sha256(p) for p in files},
            "note": "SHA-256 of every file, so changes after collection can be detected.",
        },
    )
    return out_dir


def zip_folder(folder: Path) -> Path:
    target = folder.with_suffix(".zip")
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                zf.write(path, Path(folder.name) / path.relative_to(folder))
    return target
