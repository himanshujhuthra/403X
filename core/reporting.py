"""Professional JSON and HTML report rendering."""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from config import APP_NAME, AUTHOR, COPYRIGHT, LICENSE_NAME, REPORT_DIR, VERSION
from core.baseline import ResponseProfile
from core.output import Finding


def build_report_data(
    *,
    target: str,
    baseline: ResponseProfile,
    findings: list[Finding],
    telemetry: dict[str, Any],
    modules_run: list[str],
    total_requests: int,
    errors: int,
    duration: float,
) -> dict[str, Any]:
    confirmed = [finding for finding in findings if finding.confirmed]
    false_positives = [finding for finding in findings if finding.result == "FALSE_POSITIVE"]
    interesting = [finding for finding in findings if finding.result not in {"FALSE_POSITIVE", "CONFIRMED_BYPASS"}]
    return {
        "tool": APP_NAME,
        "author": AUTHOR,
        "version": VERSION,
        "license": LICENSE_NAME,
        "copyright": COPYRIGHT,
        "target": target,
        "generated_at": datetime.now(UTC).isoformat(),
        "summary": {
            "target": target,
            "fingerprint": baseline.fingerprint.summary,
            "modules_run": modules_run,
            "total_requests": total_requests,
            "interesting_hits": len(findings),
            "confirmed_hits": len(confirmed),
            "false_positives": len(false_positives),
            "errors": errors,
            "scan_duration": round(duration, 2),
        },
        "baseline": {
            "url": baseline.url,
            "status_code": baseline.status_code,
            "content_length": baseline.content_length,
            "title": baseline.title,
            "body_hash": baseline.body_hash,
            "redirect_target": baseline.redirect_target,
            "body_snippet": baseline.body_snippet,
            "fingerprint": baseline.fingerprint.summary,
        },
        "confirmed_findings": [_finding_json(finding) for finding in confirmed],
        "interesting_findings": [_finding_json(finding) for finding in interesting],
        "false_positives": [_finding_json(finding) for finding in false_positives],
        "errors": telemetry.get("errors", {}),
        "evidence_details": [_finding_json(finding) for finding in findings if finding.evidence],
        "payload_telemetry": telemetry,
        "findings": [_finding_json(finding) for finding in findings],
    }


def save_json_report(data: dict[str, Any], output: str | None = None) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    destination = Path(output) if output else REPORT_DIR / f"403x-report-{timestamp}.json"
    if destination.suffix.lower() != ".json":
        destination = destination.with_suffix(".json")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return destination


def save_html_report(data: dict[str, Any], output: str | None = None) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    destination = Path(output) if output else REPORT_DIR / f"403x-report-{timestamp}.html"
    if destination.suffix.lower() != ".html":
        destination = destination.with_suffix(".html")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_html_report(data), encoding="utf-8")
    return destination


def render_html_report(data: dict[str, Any]) -> str:
    summary = data["summary"]
    confirmed = data["confirmed_findings"]
    interesting = data["interesting_findings"]
    false_positives = data["false_positives"]
    evidence = data["evidence_details"]
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>403X Report - {_e(summary['target'])}</title>
  <style>
    body {{ font-family: Inter, Segoe UI, Arial, sans-serif; margin: 0; background: #f7f8fa; color: #1f2937; }}
    header {{ background: #111827; color: white; padding: 28px 36px; }}
    header h1 {{ margin: 0 0 6px; font-size: 24px; }}
    header p {{ margin: 0; color: #cbd5e1; }}
    main {{ padding: 28px 36px; max-width: 1180px; margin: 0 auto; }}
    section {{ margin-bottom: 26px; background: white; border: 1px solid #e5e7eb; border-radius: 8px; padding: 20px; }}
    h2 {{ margin-top: 0; font-size: 18px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ padding: 10px; border-bottom: 1px solid #e5e7eb; text-align: left; vertical-align: top; }}
    th {{ background: #f3f4f6; color: #374151; }}
    code, pre {{ font-family: Consolas, monospace; font-size: 12px; }}
    pre {{ white-space: pre-wrap; background: #111827; color: #e5e7eb; padding: 12px; border-radius: 6px; overflow-x: auto; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }}
    .metric {{ background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 6px; padding: 12px; }}
    .metric strong {{ display: block; font-size: 12px; color: #6b7280; }}
    .metric span {{ font-size: 18px; font-weight: 700; }}
    .high {{ color: #b91c1c; font-weight: 700; }}
    .medium {{ color: #b45309; font-weight: 700; }}
    .low {{ color: #374151; font-weight: 700; }}
  </style>
</head>
<body>
  <header>
    <h1>{_e(data['tool'])}</h1>
    <p>Author: {_e(data['author'])} | {_e(data.get('license', 'MIT License'))} | {_e(data.get('copyright', 'Copyright (c) HIMANSHU'))} | Generated: {_e(data['generated_at'])}</p>
  </header>
  <main>
    <section>
      <h2>1. Scan Summary</h2>
      <div class="grid">
        {_metric('Target', summary['target'])}
        {_metric('Fingerprint', summary['fingerprint'])}
        {_metric('Requests', summary['total_requests'])}
        {_metric('Interesting Hits', summary['interesting_hits'])}
        {_metric('Confirmed Hits', summary['confirmed_hits'])}
        {_metric('False Positives', summary['false_positives'])}
        {_metric('Errors', summary['errors'])}
        {_metric('Duration', str(summary['scan_duration']) + 's')}
      </div>
    </section>
    <section>
      <h2>2. Confirmed Findings</h2>
      {_findings_table(confirmed)}
    </section>
    <section>
      <h2>3. Interesting Findings</h2>
      {_findings_table(interesting)}
    </section>
    <section>
      <h2>4. False Positives</h2>
      {_findings_table(false_positives)}
    </section>
    <section>
      <h2>5. Errors</h2>
      <pre>{_e(json.dumps(data.get('errors', {}), indent=2))}</pre>
    </section>
    <section>
      <h2>6. Evidence Details</h2>
      {_evidence_blocks(evidence)}
    </section>
  </main>
</body>
</html>"""


def _finding_json(finding: Finding) -> dict[str, Any]:
    data = asdict(finding)
    if finding.evidence:
        data.update(
            {
                "target": finding.evidence.get("target"),
                "request": finding.evidence.get("request"),
                "response": finding.evidence.get("response"),
                "baseline": finding.evidence.get("baseline"),
                "evidence": finding.evidence.get("evidence"),
            }
        )
    return data


def _findings_table(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "<p>No entries.</p>"
    rows = []
    for finding in findings:
        rows.append(
            "<tr>"
            f"<td>{_e(finding.get('payload', '-'))}</td>"
            f"<td>{_e(finding.get('module', '-'))}</td>"
            f"<td>{_e(finding.get('status_change', '-'))}</td>"
            f"<td class='{_e(str(finding.get('confidence', 'LOW')).lower())}'>{_e(finding.get('confidence', '-'))}</td>"
            f"<td>{_e(finding.get('confirmation_status', '-'))}</td>"
            f"<td>{_e(finding.get('evidence_verdict', '-'))}</td>"
            f"<td>{_e(finding.get('reason', '-'))}</td>"
            "</tr>"
        )
    return (
        "<table><thead><tr><th>Payload</th><th>Module</th><th>Status Change</th>"
        "<th>Confidence</th><th>Confirmation</th><th>Evidence Verdict</th><th>Reason</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _evidence_blocks(evidence: list[dict[str, Any]]) -> str:
    if not evidence:
        return "<p>No evidence captured.</p>"
    blocks = []
    for item in evidence:
        blocks.append(
            f"<h3>{_e(item.get('module', '-'))}: {_e(item.get('payload', '-'))}</h3>"
            f"<pre>{_e(json.dumps(item.get('evidence', {}), indent=2))}</pre>"
        )
    return "".join(blocks)


def _metric(label: str, value: object) -> str:
    return f"<div class='metric'><strong>{_e(label)}</strong><span>{_e(value)}</span></div>"


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)
