"""Terminal and JSON reporting utilities."""

from __future__ import annotations

from dataclasses import dataclass, field

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from config import APP_NAME, AUTHOR, COPYRIGHT, LICENSE_NAME, VERSION
from core.baseline import ResponseProfile
from core.diff import DiffResult


@dataclass(slots=True)
class ScanStatus:
    target: str
    current_module: str = "initializing"
    payload_progress: str = "0/0"
    current_payload: str = "-"
    requests_sent: int = 0
    interesting_results: int = 0
    errors: int = 0
    rate: str = "auto"
    status: str = "starting"
    fingerprint: str = "Unknown"
    current_family: str = "-"
    stage: str = "-"
    current_signal: str = "-"
    adaptive_active: str = "no"
    current_combination: str = "-"
    combination_queue: str = "0"
    confirmed_hits: int = 0
    false_positives: int = 0


@dataclass(slots=True)
class Finding:
    module: str
    family: str
    payload: str
    tags: list[str]
    priority: int
    stage: int
    method: str
    url: str
    status_code: int
    length: int
    title: str
    redirect: str | None
    score: int
    severity: str
    verdict: str
    signals: list[str]
    adaptive: bool = False
    confirmed: bool = False
    depth: int = 1
    reason: str = ""
    confidence: str = "LOW"
    confirmation_status: str = "UNCONFIRMED"
    evidence_verdict: str = "MANUAL REVIEW"
    result: str = "INTERESTING"
    false_positive: bool = False
    status_change: str = "-"
    length_change: str = "-"
    evidence: dict[str, object] = field(default_factory=dict)


def build_banner(console: Console) -> Panel:
    width = max(40, console.size.width)
    subtitle = f"{APP_NAME} v{VERSION}"
    content = Text()
    content.append("403X", style="bold cyan")
    content.append("  ")
    content.append(subtitle, style="bold white")
    content.append("\n")
    content.append(f"{AUTHOR}", style="green")
    content.append(f"  |  {LICENSE_NAME}  |  {COPYRIGHT}", style="dim")
    return Panel(content, box=box.SQUARE, expand=True, width=width)


def build_status_panel(status: ScanStatus, console: Console) -> Panel:
    table = Table.grid(expand=True)
    table.add_column(ratio=1)
    table.add_column(ratio=2)

    rows = [
        ("Target", status.target),
        ("Fingerprint", status.fingerprint),
        ("Current Module", status.current_module),
        ("Current Family", status.current_family),
        ("Payload Progress", status.payload_progress),
        ("Current Payload", status.current_payload),
        ("Requests Sent", str(status.requests_sent)),
        ("Interesting Results", str(status.interesting_results)),
        ("Errors", str(status.errors)),
        ("Rate", status.rate),
        ("Stage", status.stage),
        ("Current Signal", status.current_signal),
        ("Adaptive Expansion Active", status.adaptive_active),
        ("Current Combination", status.current_combination),
        ("Combination Queue", status.combination_queue),
        ("Confirmed Hits", str(status.confirmed_hits)),
        ("False Positives", str(status.false_positives)),
        ("Status", status.status),
    ]
    for label, value in rows:
        table.add_row(Text(label, style="bold cyan"), Text(value, overflow="fold"))

    return Panel(table, title="Live Scan", border_style="cyan", box=box.ROUNDED, expand=True, width=console.size.width)


def baseline_table(baseline: ResponseProfile) -> Table:
    table = Table(title="Baseline", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Value", overflow="fold")
    table.add_row("Status", str(baseline.status_code))
    table.add_row("Length", str(baseline.content_length))
    table.add_row("Title", baseline.title or "-")
    table.add_row("Hash", baseline.body_hash[:16])
    table.add_row("Redirect", baseline.redirect_target or "-")
    table.add_row("Fingerprint", baseline.fingerprint.summary)
    table.add_row("Snippet", baseline.body_snippet or "-")
    return table


def findings_table(findings: list[Finding]) -> Table:
    table = Table(title="Findings", box=box.SIMPLE_HEAVY, expand=True)
    table.add_column("#", justify="right", no_wrap=True)
    table.add_column("Module", no_wrap=True)
    table.add_column("Family", no_wrap=True)
    table.add_column("Payload", overflow="fold")
    table.add_column("Status", justify="right", no_wrap=True)
    table.add_column("Length", justify="right", no_wrap=True)
    table.add_column("Score", justify="right", no_wrap=True)
    table.add_column("Confidence", no_wrap=True)
    table.add_column("Confirmation", no_wrap=True)
    table.add_column("Evidence Verdict", overflow="fold")

    if not findings:
        table.add_row("-", "-", "-", "No interesting findings", "-", "-", "-", "-", "-", "-")
        return table

    for idx, finding in enumerate(findings, start=1):
        style = "red" if finding.result == "CONFIRMED_BYPASS" else "yellow" if finding.result == "POSSIBLE_BYPASS" else "dim" if finding.false_positive else "white"
        table.add_row(
            str(idx),
            finding.module,
            finding.family,
            finding.payload,
            finding.status_change,
            finding.length_change,
            str(finding.score),
            finding.confidence,
            finding.confirmation_status,
            finding.evidence_verdict,
            style=style,
        )
    return table


def diagnostic_panel(title: str, reasons: list[str], next_steps: list[str], *, level: str = "ERROR") -> Panel:
    group = Group(
        Text(title, style="bold red" if level == "ERROR" else "bold yellow"),
        Text("\nPossible reasons:", style="bold"),
        *[Text(f"- {reason}") for reason in reasons],
        Text("\nNext steps:", style="bold"),
        *[Text(f"- {step}") for step in next_steps],
    )
    return Panel(group, title=level, border_style="red" if level == "ERROR" else "yellow")


def finding_from_diff(
    module: str,
    family: str,
    payload: str,
    tags: list[str],
    priority: int,
    stage: int,
    profile: ResponseProfile,
    diff: DiffResult,
) -> Finding:
    signals = []
    if diff.status_changed:
        signals.append("status changed")
    if diff.length_changed:
        signals.append("length changed")
    if diff.hash_changed:
        signals.append("hash changed")
    if diff.title_changed:
        signals.append("title changed")
    if diff.redirect_changed:
        signals.append("redirect changed")
    if diff.headers_changed:
        signals.append("headers changed")
    if diff.keywords_found:
        signals.append("keywords: " + ", ".join(diff.keywords_found))
    if diff.login_form_detected:
        signals.append("login form detected")
    if diff.admin_keyword_detected:
        signals.append("admin keyword detected")
    if diff.dashboard_keyword_detected:
        signals.append("dashboard keyword detected")

    return Finding(
        module=module,
        family=family,
        payload=payload,
        tags=tags,
        priority=priority,
        stage=stage,
        method=profile.method,
        url=profile.url,
        status_code=profile.status_code,
        length=profile.content_length,
        title=profile.title,
        redirect=profile.redirect_target,
        score=diff.score.value,
        severity=diff.score.level,
        verdict=diff.verdict,
        signals=signals,
        status_change="changed" if diff.status_changed else "same",
        length_change="changed" if diff.length_changed else "same",
    )


def summary_panel(
    *,
    target: str,
    fingerprint: str,
    requests: int,
    interesting: int,
    confirmed: int,
    false_positives: int,
    errors: int,
    duration: float,
) -> Panel:
    table = Table.grid(expand=True)
    table.add_column(ratio=1)
    table.add_column(ratio=2)
    for label, value in (
        ("Target", target),
        ("Fingerprint", fingerprint),
        ("Requests", requests),
        ("Interesting Hits", interesting),
        ("Confirmed Hits", confirmed),
        ("False Positives", false_positives),
        ("Errors", errors),
        ("Duration", f"{duration:.1f}s"),
    ):
        table.add_row(Text(str(label), style="bold cyan"), Text(str(value), overflow="fold"))
    return Panel(table, title="Final Summary", border_style="green", expand=True)
