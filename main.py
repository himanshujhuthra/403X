from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from urllib.parse import urlsplit, urlunsplit

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.syntax import Syntax

from core.config_loader import load_config

from config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_DELAY,
    DEFAULT_RATE,
    DEFAULT_TIMEOUT,
)
from core.baseline import ResponseProfile, collect_baseline, profile_response
from core.confirmation import ConfirmationResult, validate_finding
from core.diff import compare_response
from core.combination_engine import CombinationEngine, CombinationPlan, SignalPayload
from core.evidence import build_diff_evidence, build_finding_evidence, build_request_evidence, build_response_evidence
from core.errors import diagnostic_from_exception
from core.logger import DebugLogger
from core.output import (
    Finding,
    ScanStatus,
    baseline_table,
    build_banner,
    build_status_panel,
    diagnostic_panel,
    finding_from_diff,
    findings_table,
    summary_panel,
)
from core.payload_manager import append_payload, export_payloads, normalize_payload_files, validate_payloads
from core.payload_engine import PayloadEngine, PayloadTelemetry, PlannedPayload
from core.reporting import build_report_data, save_html_report, save_json_report
from core.requester import AsyncRequester, RateController


@dataclass(slots=True)
class ScanCase:
    module: str
    family: str
    payload: str
    url: str
    method: str
    headers: dict[str, str]
    tags: list[str]
    priority: int
    stage: int
    priority_reason: str
    adaptive: bool = False
    combination_depth: int = 1
    combination_reason: str = ""
    signal_label: str = ""


def normalize_url(url: str) -> str:
    candidate = url.strip()
    if not urlsplit(candidate).scheme:
        candidate = f"https://{candidate}"
    return candidate


def parse_header_values(values: list[str] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for value in values or []:
        if ":" not in value:
            raise ValueError(f"invalid header format: {value!r}; expected 'Name: value'")
        key, header_value = value.split(":", 1)
        headers[key.strip()] = header_value.strip()
    return headers


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="403x",
        description="403x - SMART 403/401 ACCESS CONTROL BYPASS SCANNER by HIMANSHU",
        epilog="MIT License | Copyright (c) HIMANSHU",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("-u", "--url", help="Target URL to assess")
    parser.add_argument("--header", action="store_true", help="Run header bypass module")
    parser.add_argument("--path", action="store_true", help="Run path mutation module")
    parser.add_argument("--method", action="store_true", help="Run HTTP method module")
    parser.add_argument("--verb-override", action="store_true", help="Run verb override module")
    parser.add_argument("--port", action="store_true", help="Run port bypass module")
    parser.add_argument("--protocol", action="store_true", help="Run protocol module")
    parser.add_argument("--http-version", action="store_true", help="Run HTTP version hint module")
    parser.add_argument("--extension", action="store_true", help="Run extension fuzz module")
    parser.add_argument("--case", action="store_true", help="Run case mutation module")
    parser.add_argument("--alternate", action="store_true", help="Run alternate endpoint module")
    parser.add_argument("--traversal", action="store_true", help="Run traversal module")
    parser.add_argument("--semicolon", action="store_true", help="Run semicolon trick module")
    parser.add_argument("--encode", action="store_true", help="Run encode module")
    parser.add_argument("--query", action="store_true", help="Run query confusion module")
    parser.add_argument("--host", action="store_true", help="Run host routing module")
    parser.add_argument("--all", action="store_true", help="Run all modules")
    parser.add_argument("--debug", action="store_true", help="Show structured verbose request/response logs")
    parser.add_argument("--json", action="store_true", help="Print JSON report to terminal after scan")
    parser.add_argument("--html", action="store_true", help="Generate HTML report")
    parser.add_argument("--output", help="Write JSON report to this path")
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE, help="Maximum requests per second; 0 disables cap")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="Base delay between requests")
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY, help="Concurrent request workers")
    parser.add_argument("--safe", action="store_true", help="Use conservative pacing and lower concurrency")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Request timeout in seconds")
    parser.add_argument("--proxy", help="HTTP(S) proxy URL")
    parser.add_argument("--combo-budget", type=int, default=200, help="Maximum adaptive combination requests")
    parser.add_argument("--combo-depth", type=int, default=2, choices=(2, 3), help="Maximum adaptive combination depth")
    parser.add_argument("--no-adaptive", action="store_true", help="Disable adaptive combination testing")
    parser.add_argument("--dry-run", action="store_true", help="Build and validate scan plan without sending requests")
    parser.add_argument("--module", action="append", help="Run a named module; can be repeated")
    parser.add_argument("--resume", help="Load a prior JSON report and print resumable context")
    parser.add_argument("--stats", action="store_true", help="Show payload library statistics and validation warnings")
    parser.add_argument("--replay", help="Replay evidence from a prior JSON report without scanning")
    parser.add_argument("--export-payloads", nargs="?", const="", help="Export payload TXT files to a directory")
    parser.add_argument("--health-check", action="store_true", help="Run local health checks for payloads and reports directory")
    parser.add_argument("--safe-profile", action="store_true", help="Apply conservative scan profile")
    parser.add_argument("--aggressive-profile", action="store_true", help="Apply aggressive scan profile")
    parser.add_argument("--version", action="store_true", help="Show version and exit")
    parser.add_argument("--uninstall", action="store_true", help="Uninstall 403X")
    parser.add_argument("--update", action="store_true", help="Update payload signatures from source")
    parser.add_argument("--self-update", action="store_true", help="Update the 403X tool to latest version")
    parser.add_argument(
        "--append-payload",
        nargs=2,
        metavar=("FILE", "PAYLOAD"),
        help="Append payload to an existing payload file under CUSTOM APPEND SECTION - HIMANSHU",
    )
    parser.add_argument(
        "--add-header",
        action="append",
        metavar="'Name: value'",
        help="Additional header to include with every request",
    )
    return parser


def selected_modules(args: argparse.Namespace) -> set[str]:
    module_flags = {
        "header": args.header,
        "path": args.path,
        "method": args.method,
        "verb_override": args.verb_override,
        "port": args.port,
        "protocol": args.protocol,
        "http_version": args.http_version,
        "extension": args.extension,
        "case": args.case,
        "alternate": args.alternate,
        "traversal": args.traversal,
        "semicolon": args.semicolon,
        "encode": args.encode,
        "query": args.query,
        "host": args.host,
        "combo": args.all,
    }
    if args.all:
        modules = set(module_flags)
    elif any(module_flags.values()):
        modules = {module for module, enabled in module_flags.items() if enabled}
    elif args.module:
        modules = set()
    else:
        modules = set(module_flags)
    for module_name in args.module or []:
        normalized = module_name.strip().replace("-", "_")
        if normalized not in module_flags:
            raise ValueError(f"unknown module: {module_name}")
        modules.add(normalized)
    return modules


def build_cases(url: str, base_headers: dict[str, str], plan: list[PlannedPayload]) -> list[ScanCase]:
    return [_case_from_plan(url, base_headers, item) for item in plan]


def build_adaptive_case(
    url: str,
    signal_case: ScanCase,
    combination: CombinationPlan,
) -> ScanCase:
    target_url = signal_case.url
    method = signal_case.method
    headers = dict(signal_case.headers)

    for item in combination.additions:
        target_url, method, headers = _apply_planned_payload(url, target_url, method, headers, item)

    priority_label = "HIGH" if combination.weight >= 520 else "MEDIUM" if combination.weight >= 390 else "LOW"
    return ScanCase(
        module="adaptive_combo",
        family="adaptive-combo",
        payload=combination.label,
        url=target_url,
        method=method,
        headers=headers,
        tags=["adaptive", *combination.families],
        priority=combination.weight,
        stage=5,
        priority_reason=f"{priority_label}: {combination.reason}",
        adaptive=True,
        combination_depth=combination.depth,
        combination_reason=combination.reason,
        signal_label=f"{signal_case.module}:{signal_case.payload}",
    )


def _apply_planned_payload(
    original_url: str,
    target_url: str,
    method: str,
    headers: dict[str, str],
    item: PlannedPayload,
) -> tuple[str, str, dict[str, str]]:
    value = item.payload.value
    if item.module in {"header", "verb_override"}:
        headers.update(_header_from_payload(value))
    elif item.module == "method":
        method = value.upper()
    elif item.module in {"path", "alternate", "traversal", "semicolon", "encode", "case"}:
        target_url = _mutate_path(original_url, value)
    elif item.module == "extension":
        target_url = _append_extension(target_url, value)
    elif item.module == "query":
        target_url = _apply_query(target_url, value)
    elif item.module == "host":
        headers.update(_host_headers(value))
    elif item.module == "port":
        headers.update(_port_headers(original_url, value))
    elif item.module == "protocol":
        target_url, headers = _protocol_case(target_url, headers, value)
    elif item.module == "http_version":
        headers.update(_http_version_headers(value))
    elif item.module == "combo":
        target_url, headers, method = _combo_case(target_url, headers, value)
    return target_url, method, headers


def _case_from_plan(url: str, base_headers: dict[str, str], item: PlannedPayload) -> ScanCase:
    payload = item.payload
    target_url = url
    method = "GET"
    headers = dict(base_headers)
    value = payload.value

    if item.module in {"header", "verb_override"}:
        headers.update(_header_from_payload(value))
    elif item.module == "method":
        method = value.upper()
    elif item.module in {"path", "alternate", "traversal", "semicolon", "encode", "case"}:
        target_url = _mutate_path(url, value)
    elif item.module == "extension":
        target_url = _append_extension(url, value)
    elif item.module == "query":
        target_url = _apply_query(url, value)
    elif item.module == "host":
        headers.update(_host_headers(value))
    elif item.module == "port":
        headers.update(_port_headers(url, value))
    elif item.module == "protocol":
        target_url, headers = _protocol_case(url, headers, value)
    elif item.module == "http_version":
        headers.update(_http_version_headers(value))
    elif item.module == "combo":
        target_url, headers, method = _combo_case(url, headers, value)

    return ScanCase(
        module=item.module,
        family=payload.family,
        payload=value,
        url=target_url,
        method=method,
        headers=headers,
        tags=payload.tags,
        priority=item.effective_priority,
        stage=item.stage,
        priority_reason=item.priority_reason,
    )


def _header_from_payload(value: str) -> dict[str, str]:
    if ":" in value:
        key, header_value = value.split(":", 1)
        return {key.strip(): header_value.strip()}
    if value.lower().startswith("x-http-method"):
        return {value: "GET"}
    return {value: "127.0.0.1"}


def _host_headers(value: str) -> dict[str, str]:
    if ":" in value and not value.startswith("http"):
        key, header_value = value.split(":", 1)
        return {key.strip(): header_value.strip()}
    return {"X-Forwarded-Host": value, "X-Host": value}


def _port_headers(url: str, value: str) -> dict[str, str]:
    parts = urlsplit(url)
    host = parts.hostname or parts.netloc
    port = value.strip().lstrip(":")
    return {"Host": f"{host}:{port}", "X-Forwarded-Port": port}


def _protocol_case(url: str, headers: dict[str, str], value: str) -> tuple[str, dict[str, str]]:
    lowered = value.lower()
    if lowered in {"http", "https"}:
        parts = urlsplit(url)
        return urlunsplit((lowered, parts.netloc, parts.path or "/", parts.query, parts.fragment)), headers
    headers.update(_header_from_payload(value))
    return url, headers


def _http_version_headers(value: str) -> dict[str, str]:
    version = value.upper()
    return {
        "X-HTTP-Version": version,
        "Connection": "close" if version in {"HTTP/1.0", "HTTP/1.1"} else "keep-alive",
    }


def _combo_case(url: str, headers: dict[str, str], value: str) -> tuple[str, dict[str, str], str]:
    method = "GET"
    target_url = url
    for part in [piece.strip() for piece in value.split("&&") if piece.strip()]:
        if part.upper().startswith("METHOD="):
            method = part.split("=", 1)[1].strip().upper()
        elif part.upper().startswith("PATH="):
            target_url = _mutate_path(url, part.split("=", 1)[1].strip())
        elif part.upper().startswith("HEADER="):
            headers.update(_header_from_payload(part.split("=", 1)[1].strip()))
        elif part.upper().startswith("QUERY="):
            target_url = _apply_query(url, part.split("=", 1)[1].strip())
    return target_url, headers, method


def _mutate_path(url: str, mutation: str) -> str:
    parts = urlsplit(url)
    original = parts.path or "/"
    clean = original.lstrip("/")
    if "{path}" in mutation:
        new_path = mutation.replace("{path}", clean)
    elif mutation.startswith("/"):
        new_path = mutation
    else:
        new_path = f"/{mutation}"
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


def _append_extension(url: str, extension: str) -> str:
    parts = urlsplit(url)
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc, f"{path}{extension}", parts.query, parts.fragment))


def _apply_query(url: str, query: str) -> str:
    parts = urlsplit(url)
    raw = query[1:] if query.startswith("?") else query
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", raw, parts.fragment))


async def evaluate_case(
    requester: AsyncRequester,
    baseline: ResponseProfile,
    case: ScanCase,
    status: ScanStatus,
    telemetry: PayloadTelemetry,
    proxy: str | None,
    error_categories: dict[str, int],
    confirm: bool = False,
) -> Finding | None:
    status.current_module = case.module
    status.current_family = case.family
    status.current_payload = case.payload
    status.stage = f"Stage {case.stage}"
    status.current_signal = case.signal_label or "-"
    status.current_combination = case.payload if case.adaptive else "-"
    snapshot = await requester.request(case.url, method=case.method, headers=case.headers)
    profile = profile_response(snapshot)
    requester.debug_logger.response(
        status=profile.status_code,
        headers=profile.headers,
        body_size=profile.content_length,
        body_hash=profile.body_hash,
        title=profile.title,
        redirect=profile.redirect_target,
    )
    status.requests_sent += 1
    if profile.status_code == 429:
        status.status = "throttling detected; slowing scan"
    diff = compare_response(baseline, profile)
    requester.debug_logger.analysis(
        module=case.module,
        family=case.family,
        payload=case.payload,
        score=diff.score.value,
        severity=diff.score.level,
        verdict=diff.verdict,
        signals=_signals_for_debug(diff),
        priority_reason=case.priority_reason,
    )
    if diff.verdict == "Normal":
        return None
    finding = finding_from_diff(
        case.module,
        case.family,
        case.payload,
        case.tags,
        case.priority,
        case.stage,
        profile,
        diff,
    )
    finding.adaptive = case.adaptive
    finding.depth = case.combination_depth
    finding.reason = case.combination_reason or case.priority_reason
    confirmation_profile: ResponseProfile | None = None
    try:
        confirmation_snapshot = await requester.request(case.url, method=case.method, headers=case.headers)
        status.requests_sent += 1
        confirmation_profile = profile_response(confirmation_snapshot)
    except Exception as exc:  # noqa: BLE001 - keep first result but mark as manual review
        status.errors += 1
        _record_error(error_categories, exc)
        diagnostic = diagnostic_from_exception(exc)
        requester.debug_logger.error(diagnostic)

    confirmation = validate_finding(
        baseline=baseline,
        first_profile=profile,
        first_diff=diff,
        confirmation_profile=confirmation_profile,
    )
    _apply_confirmation_to_finding(
        finding=finding,
        confirmation=confirmation,
        baseline=baseline,
        profile=profile,
        diff=diff,
        case=case,
        target=baseline.url,
        proxy=proxy,
    )
    if case.adaptive:
        finding.score = min(finding.score + 20, 200)
        if finding.score >= 90:
            finding.severity = "HIGH"
        if finding.confirmed:
            finding.score = min(finding.score + 20, 200)
            finding.severity = "HIGH"
            finding.verdict = "High Confidence Bypass"
            finding.result = "CONFIRMED_BYPASS"
    if finding.evidence:
        finding.evidence["score"] = finding.score
    telemetry.record_case_hit(module=case.module, family=case.family, payload=case.payload, score=diff.score.value)
    return finding


def _apply_confirmation_to_finding(
    *,
    finding: Finding,
    confirmation: ConfirmationResult,
    baseline: ResponseProfile,
    profile: ResponseProfile,
    diff: object,
    case: ScanCase,
    target: str,
    proxy: str | None,
) -> None:
    finding.confirmed = confirmation.confirmed
    finding.false_positive = confirmation.false_positive
    finding.confirmation_status = confirmation.status
    finding.confidence = confirmation.confidence
    finding.evidence_verdict = confirmation.evidence_verdict
    finding.reason = confirmation.reason
    finding.status_change = f"{baseline.status_code} -> {profile.status_code}" if getattr(diff, "status_changed", False) else "same"
    finding.length_change = (
        f"{baseline.content_length} -> {profile.content_length}" if getattr(diff, "length_changed", False) else "same"
    )
    if confirmation.false_positive:
        finding.result = "FALSE_POSITIVE"
        finding.verdict = "False Positive"
        finding.severity = "LOW"
    elif confirmation.confirmed and profile.status_code in {200, 201, 202, 204, 206, 301, 302, 307, 308}:
        finding.result = "CONFIRMED_BYPASS"
        finding.verdict = "High Confidence Bypass"
        finding.severity = "HIGH"
    elif confirmation.status == "UNSTABLE":
        finding.result = "MANUAL_REVIEW"
        finding.verdict = "Unstable / Need Manual Review"
    else:
        finding.result = "POSSIBLE_BYPASS" if finding.score >= 60 else "INTERESTING"

    request_evidence = build_request_evidence(method=case.method, url=case.url, headers=case.headers, proxy=proxy)
    response_evidence = build_response_evidence(profile)
    diff_evidence = build_diff_evidence(baseline=baseline, current=profile, diff=diff)
    finding.evidence = build_finding_evidence(
        target=target,
        module=case.module,
        payload=case.payload,
        request=request_evidence,
        response=response_evidence,
        baseline=baseline,
        diff=diff_evidence,
        analysis=confirmation.analysis,
        reason=finding.reason,
        score=finding.score,
        confidence=finding.confidence,
        confirmation_status=finding.confirmation_status,
    )


def _signals_for_debug(diff: object) -> list[str]:
    signals: list[str] = []
    for attr, label in (
        ("status_changed", "status changed +20"),
        ("length_changed", "length changed +30"),
        ("hash_changed", "hash changed +40"),
        ("title_changed", "title changed +25"),
        ("redirect_changed", "redirect changed +20"),
        ("headers_changed", "headers changed"),
        ("login_form_detected", "login form detected +50"),
        ("admin_keyword_detected", "admin keyword detected +50"),
        ("dashboard_keyword_detected", "dashboard keyword detected +50"),
    ):
        if getattr(diff, attr, False):
            signals.append(label)
    keywords = getattr(diff, "keywords_found", [])
    if keywords:
        signals.append("keywords: " + ", ".join(keywords))
    return signals


def _signal_from_finding(case_index: int, case: ScanCase, finding: Finding) -> SignalPayload:
    return SignalPayload(
        case_index=case_index,
        module=case.module,
        family=case.family,
        payload=case.payload,
        score=finding.score,
        signals=finding.signals,
        priority=case.priority,
    )


def _update_result_counters(status: ScanStatus, findings: list[Finding]) -> None:
    status.interesting_results = len([finding for finding in findings if not finding.false_positive])
    status.confirmed_hits = len([finding for finding in findings if finding.confirmed])
    status.false_positives = len([finding for finding in findings if finding.false_positive])


def _eligible_signal(finding: Finding) -> bool:
    return not finding.false_positive and finding.confirmation_status in {"CONFIRMED", "UNSTABLE", "MANUAL_REVIEW"}


def _record_error(error_categories: dict[str, int], exc: Exception) -> None:
    diagnostic = diagnostic_from_exception(exc)
    title = diagnostic.title.lower()
    if "resolve" in title or "dns" in title:
        category = "DNS"
    elif "timeout" in title:
        category = "Timeout"
    elif "ssl" in title:
        category = "SSL"
    elif "proxy" in title:
        category = "Proxy"
    elif "too many requests" in title or "429" in title:
        category = "Rate limit"
    elif "challenge" in title or "waf" in title:
        category = "WAF challenge"
    else:
        category = "Unknown"
    error_categories[category] = error_categories.get(category, 0) + 1


def apply_profiles(args: argparse.Namespace) -> None:
    if args.safe_profile:
        args.safe = True
        args.concurrency = min(args.concurrency, 3)
        args.rate = args.rate or 2.0
        args.delay = max(args.delay, 0.35)
        args.combo_budget = min(args.combo_budget, 100)
        args.combo_depth = 2
    if args.aggressive_profile:
        args.safe = False
        args.concurrency = max(args.concurrency, 16)
        args.rate = args.rate or 0.0
        args.delay = min(args.delay, 0.05)
        args.combo_budget = max(args.combo_budget, 500)
        args.combo_depth = 3


async def handle_utility_commands(args: argparse.Namespace, console: Console) -> int | None:
    if args.version:
        from config import VERSION, AUTHOR
        console.print(Panel(f"403X v{VERSION}\nAuthor: {AUTHOR}", border_style="cyan"))
        return 0
    if args.uninstall:
        import subprocess, shutil, os
        console.print(Panel("Uninstalling 403X via pipx...", border_style="yellow"))
        subprocess.run(["pipx", "uninstall", "403x"], check=False)
        config_dir = Path(os.path.expanduser("~/.403x"))
        if config_dir.exists():
            shutil.rmtree(config_dir, ignore_errors=True)
        console.print("[+] Uninstallation complete.")
        return 0
    if args.self_update:
        import subprocess
        console.print(Panel("Upgrading 403X...", border_style="cyan"))
        result = subprocess.run(["pipx", "upgrade", "403x"], capture_output=True, text=True)
        if result.returncode == 0:
            console.print("[+] Upgrade successful.")
        else:
            console.print("[-] Upgrade via pipx failed. Trying pip...")
            subprocess.run(["pip", "install", "--upgrade", "git+https://github.com/himanshujhuthra/403x.git"], check=False)
        return 0
    if args.update:
        return await update_payloads(console)
    if args.append_payload:
        filename, payload = args.append_payload
        ok, message = append_payload(filename, payload)
        console.print(Panel(message, border_style="green" if ok else "yellow"))
        return 0 if ok else 2
    if args.export_payloads is not None:
        destination = args.export_payloads or None
        output = export_payloads(destination)
        console.print(Panel(f"Payloads exported: {output}", border_style="green"))
        return 0
    if args.stats:
        render_payload_stats(console)
        return 0
    if args.health_check:
        return run_comprehensive_health_check(console)
    if args.resume:
        render_report_context(console, args.resume, "Resume Context")
        return 0
    if args.replay:
        return await run_replay(args.replay, args, console)
    return None


def render_payload_stats(console: Console) -> None:
    from rich.table import Table

    stats = validate_payloads()
    table = Table(title="Payload Library Stats", expand=True)
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Files", str(stats.files))
    table.add_row("Payloads", str(stats.payloads))
    table.add_row("Comments", str(stats.comments))
    table.add_row("Duplicates", str(stats.duplicates))
    table.add_row("Warnings", str(len(stats.issues)))
    console.print(table)
    if stats.issues:
        issue_table = Table(title="Payload Validation Warnings", expand=True)
        issue_table.add_column("File")
        issue_table.add_column("Line", justify="right")
        issue_table.add_column("Level")
        issue_table.add_column("Message")
        issue_table.add_column("Value", overflow="fold")
        for issue in stats.issues[:50]:
            issue_table.add_row(issue.file, str(issue.line), issue.level, issue.message, issue.value)
        console.print(issue_table)


def render_report_context(console: Console, path: str, title: str) -> None:
    report_path = Path(path)
    if not report_path.exists():
        raise ValueError(f"report not found: {path}")
    data = json.loads(report_path.read_text(encoding="utf-8"))
    summary = data.get("summary", {})
    console.print(Panel(Syntax(json.dumps(summary, indent=2), "json", word_wrap=True), title=title, border_style="cyan"))
    evidence = data.get("evidence_details", [])[:10]
    if evidence:
        console.print(Panel(Syntax(json.dumps(evidence, indent=2), "json", word_wrap=True), title="Evidence Preview", border_style="green"))


def render_dry_run(console: Console, url: str, fingerprint: str, cases: list[ScanCase]) -> None:
    from rich.table import Table

    table = Table(title="Dry Run Scan Plan", expand=True)
    table.add_column("Stage", justify="right")
    table.add_column("Module")
    table.add_column("Family")
    table.add_column("Payload", overflow="fold")
    table.add_column("Priority", justify="right")
    for case in cases[:80]:
        table.add_row(str(case.stage), case.module, case.family, case.payload, str(case.priority))
    console.print(Panel(f"Target: {url}\nFingerprint: {fingerprint}\nPlanned requests: {len(cases)}", title="Dry Run", border_style="cyan"))
    console.print(table)


async def update_payloads(console: Console) -> int:
    import httpx, shutil, os
    from config import PAYLOAD_DIR
    from core.payload_manager import PAYLOAD_FILES, CUSTOM_SECTION
    console.print(Panel("Updating payloads from GitHub...", border_style="cyan"))
    
    base_url = "https://raw.githubusercontent.com/himanshujhuthra/403x/main/payloads/"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            for filename in PAYLOAD_FILES:
                resp = await client.get(f"{base_url}{filename}")
                if resp.status_code != 200:
                    continue
                
                new_content = resp.text.splitlines()
                path = PAYLOAD_DIR / filename
                if not path.exists():
                    path.write_text(resp.text, encoding="utf-8")
                    console.print(f"[+] Downloaded {filename}")
                    continue
                
                # Backup and merge
                backup_path = path.with_suffix(".txt.bak")
                shutil.copy2(path, backup_path)
                
                old_lines = path.read_text(encoding="utf-8").splitlines()
                custom_lines = []
                in_custom = False
                for line in old_lines:
                    if line.strip() == CUSTOM_SECTION:
                        in_custom = True
                    if in_custom:
                        custom_lines.append(line)
                
                # Merge
                merged = new_content
                if custom_lines:
                    # remove new custom section if it exists, replace with ours
                    try:
                        idx = merged.index(CUSTOM_SECTION)
                        merged = merged[:idx]
                    except ValueError:
                        pass
                    merged.extend(["", "==========================================================="])
                    merged.extend(custom_lines)
                
                path.write_text("\n".join(merged) + "\n", encoding="utf-8")
                console.print(f"[+] Updated {filename} (preserved custom)")
        console.print("[+] Payload update complete.")
        return 0
    except Exception as exc:
        console.print(f"[-] Update failed: {exc}")
        return 2


def run_comprehensive_health_check(console: Console) -> int:
    import sys, os
    from rich.table import Table
    console.print(Panel("Comprehensive Health Check", border_style="cyan"))
    
    table = Table(expand=True)
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Details")
    
    # Python version
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}"
    if sys.version_info >= (3, 9):
        table.add_row("Python Version", "[green]PASS[/]", py_ver)
    else:
        table.add_row("Python Version", "[red]FAIL[/]", py_ver)

    # Dependencies check
    try:
        import httpx, rich, yaml
        table.add_row("Dependencies", "[green]PASS[/]", "httpx, rich, pyyaml installed")
    except ImportError as exc:
        table.add_row("Dependencies", "[red]FAIL[/]", f"Missing: {exc}")
        
    # PATH check
    import shutil
    if shutil.which("403x"):
        table.add_row("Global PATH", "[green]PASS[/]", "403x binary found")
    else:
        table.add_row("Global PATH", "[yellow]WARNING[/]", "403x not in PATH")
        
    # Config check
    config_path = Path(os.path.expanduser("~/.403x/config.yaml"))
    if config_path.exists():
        table.add_row("Config File", "[green]PASS[/]", str(config_path))
    else:
        table.add_row("Config File", "[yellow]WARNING[/]", "Not found (using defaults)")
        
    # Permissions check
    config_dir = Path(os.path.expanduser("~/.403x"))
    try:
        config_dir.mkdir(parents=True, exist_ok=True)
        test_file = config_dir / ".test_write"
        test_file.touch()
        test_file.unlink()
        table.add_row("Permissions", "[green]PASS[/]", f"R/W access to {config_dir}")
    except Exception as exc:
        table.add_row("Permissions", "[red]FAIL[/]", f"Cannot write to {config_dir}")

    # Payloads
    stats = validate_payloads()
    if not [i for i in stats.issues if i.level == "ERROR"]:
        table.add_row("Payloads", "[green]PASS[/]", f"{stats.payloads} loaded")
    else:
        table.add_row("Payloads", "[red]FAIL[/]", f"{len(stats.issues)} issues")
        
    console.print(table)
    return 0


async def run_replay(path: str, args: argparse.Namespace, console: Console) -> int:
    report_path = Path(path)
    if not report_path.exists():
        console.print(f"[-] Report not found: {path}")
        return 2
        
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
        evidence_list = data.get("evidence_details", [])
        if not evidence_list:
            console.print("[-] No evidence details found in report to replay.")
            return 2
            
        console.print(Panel(f"Replaying {len(evidence_list)} requests...", border_style="cyan"))
        
        debug_logger = DebugLogger(console, enabled=True)
        rate_controller = RateController(rate=0.0, delay=0.5, safe=True)
        
        async with AsyncRequester(
            timeout=15.0, proxy=args.proxy, concurrency=1, 
            rate_controller=rate_controller, debug_logger=debug_logger
        ) as requester:
            for item in evidence_list:
                req_ev = item.get("request", {})
                old_res_ev = item.get("response", {})
                url = req_ev.get("url")
                method = req_ev.get("method", "GET")
                headers = req_ev.get("headers", {})
                body = req_ev.get("body", None)
                
                if not url:
                    continue
                    
                console.print(f"[*] Replaying {method} {url}")
                try:
                    snapshot = await requester.request(url, method=method, headers=headers, content=body)
                    new_profile = profile_response(snapshot)
                    
                    if new_profile.status_code == old_res_ev.get("status_code") and new_profile.content_length == old_res_ev.get("length"):
                        console.print("[+] [green]CONFIRMED[/]: Still matches evidence.")
                    else:
                        console.print(f"[-] [yellow]CHANGED[/]: Status {new_profile.status_code}, Length {new_profile.content_length} (Was: {old_res_ev.get('status_code')}, {old_res_ev.get('length')})")
                except Exception as exc:
                    console.print(f"[-] [red]NO LONGER WORKING[/]: Request failed - {exc}")
                    
        return 0
    except Exception as exc:
        console.print(f"[-] Replay failed: {exc}")
        return 2

async def run_scan(args: argparse.Namespace, console: Console) -> int:
    normalize_payload_files()
    
    # Merge config
    config = load_config()
    if args.rate == DEFAULT_RATE and "rate" in config:
        args.rate = float(config["rate"])
    if args.delay == DEFAULT_DELAY and "delay" in config:
        args.delay = float(config["delay"])
    if args.concurrency == DEFAULT_CONCURRENCY and "concurrency" in config:
        args.concurrency = int(config["concurrency"])
    if args.timeout == DEFAULT_TIMEOUT and "timeout" in config:
        args.timeout = float(config["timeout"])
    if not args.proxy and "proxy" in config:
        args.proxy = str(config["proxy"])
    if not args.safe and config.get("safe_mode"):
        args.safe = True

    utility_result = await handle_utility_commands(args, console)
    if utility_result is not None:
        return utility_result
    if not args.url:
        raise ValueError("the following arguments are required for scanning: -u/--url")
    apply_profiles(args)
    url = normalize_url(args.url)
    headers = parse_header_values(args.add_header)
    concurrency = min(args.concurrency, 3) if args.safe else args.concurrency
    rate = min(args.rate, 2.0) if args.safe and args.rate > 0 else args.rate
    delay = max(args.delay, 0.35) if args.safe else args.delay

    status = ScanStatus(target=url, rate=f"{rate or 'uncapped'} rps / {delay:.2f}s delay")
    debug_logger = DebugLogger(console, enabled=args.debug)
    rate_controller = RateController(rate=rate, delay=delay, safe=args.safe)
    findings: list[Finding] = []
    signals: list[SignalPayload] = []
    error_categories: dict[str, int] = {}
    telemetry = PayloadTelemetry()

    console.print(build_banner(console))

    if args.dry_run:
        engine = PayloadEngine()
        engine.load()
        plan = engine.plan("Unknown", selected_modules(args))
        cases = build_cases(url, headers, plan)
        render_dry_run(console, url, "Unknown (dry-run)", cases)
        return 0

    async with AsyncRequester(
        timeout=args.timeout,
        proxy=args.proxy,
        concurrency=concurrency,
        rate_controller=rate_controller,
        debug_logger=debug_logger,
    ) as requester:
        try:
            status.status = "collecting baseline"
            baseline = await collect_baseline(requester, url, headers)
            status.fingerprint = baseline.fingerprint.summary
        except Exception as exc:  # noqa: BLE001 - rendered as structured diagnostic
            diagnostic = diagnostic_from_exception(exc)
            console.print(diagnostic_panel(diagnostic.title, diagnostic.reasons, diagnostic.next_steps, level=diagnostic.level))
            return 2

        engine = PayloadEngine()
        engine.load()
        plan = engine.plan(baseline.fingerprint.summary, selected_modules(args))
        cases = build_cases(url, headers, plan)
        total = len(cases)
        status.status = "running"
        started = perf_counter()

        async def runner(case: ScanCase, progress_index: int, case_index: int) -> tuple[Finding | None, ScanCase, int]:
            status.payload_progress = f"{progress_index}/{total}"
            try:
                finding = await evaluate_case(requester, baseline, case, status, telemetry, args.proxy, error_categories)
                return finding, case, case_index
            except Exception as exc:  # noqa: BLE001 - keep scan alive across payload failures
                status.errors += 1
                _record_error(error_categories, exc)
                diagnostic = diagnostic_from_exception(exc)
                debug_logger.error(diagnostic)
                return None, case, case_index

        completed = 0
        if args.debug:
            for stage in range(1, 5):
                stage_cases = [(idx, case) for idx, case in enumerate(cases) if case.stage == stage]
                tasks = [
                    asyncio.create_task(runner(case, completed + offset, case_index))
                    for offset, (case_index, case) in enumerate(stage_cases, start=1)
                ]
                for task in asyncio.as_completed(tasks):
                    finding, case, case_index = await task
                    completed += 1
                    if finding:
                        findings.append(finding)
                        if _eligible_signal(finding):
                            signals.append(_signal_from_finding(case_index, case, finding))
                        _update_result_counters(status, findings)
        else:
            with Live(build_status_panel(status, console), console=console, refresh_per_second=8, transient=False) as live:
                for stage in range(1, 5):
                    status.stage = f"Stage {stage}"
                    stage_cases = [(idx, case) for idx, case in enumerate(cases) if case.stage == stage]
                    tasks = [
                        asyncio.create_task(runner(case, completed + offset, case_index))
                        for offset, (case_index, case) in enumerate(stage_cases, start=1)
                    ]
                    for task in asyncio.as_completed(tasks):
                        finding, case, case_index = await task
                        completed += 1
                        if finding:
                            findings.append(finding)
                            if _eligible_signal(finding):
                                signals.append(_signal_from_finding(case_index, case, finding))
                            _update_result_counters(status, findings)
                        live.update(build_status_panel(status, console))

                if not args.no_adaptive and signals:
                    combo_engine = CombinationEngine(max_depth=args.combo_depth, budget=args.combo_budget)
                    combo_queue = combo_engine.build_queue(
                        signals=signals,
                        base_plan=plan,
                        fingerprint=baseline.fingerprint.summary,
                        module_hit_scores=dict(telemetry.module_hit_scores),
                    )
                    status.adaptive_active = "yes"
                    status.combination_queue = str(len(combo_queue))
                    status.stage = "Adaptive"
                    adaptive_completed = 0

                    async def adaptive_runner(combo: CombinationPlan) -> tuple[Finding | None, ScanCase]:
                        signal_case = cases[combo.signal.case_index]
                        adaptive_case = build_adaptive_case(url, signal_case, combo)
                        try:
                            status.current_signal = adaptive_case.signal_label
                            status.current_combination = adaptive_case.payload
                            debug_logger.adaptive(
                                signal=adaptive_case.signal_label,
                                action=f"Expanding {combo.signal.family} with {', '.join(combo.families[1:])}",
                                priority="HIGH" if combo.weight >= 520 else "MEDIUM" if combo.weight >= 390 else "LOW",
                                combination=adaptive_case.payload,
                                reason=combo.reason,
                            )
                            finding = await evaluate_case(
                                requester,
                                baseline,
                                adaptive_case,
                                status,
                                telemetry,
                                args.proxy,
                                error_categories,
                                confirm=True,
                            )
                            return finding, adaptive_case
                        except Exception as exc:  # noqa: BLE001 - adaptive failures should not stop the scan
                            status.errors += 1
                            _record_error(error_categories, exc)
                            diagnostic = diagnostic_from_exception(exc)
                            debug_logger.error(diagnostic)
                            return None, adaptive_case

                    worker_count = max(1, concurrency)
                    for start in range(0, len(combo_queue), worker_count):
                        batch = combo_queue[start : start + worker_count]
                        tasks = [asyncio.create_task(adaptive_runner(combo)) for combo in batch]
                        for task in asyncio.as_completed(tasks):
                            finding, _case = await task
                            adaptive_completed += 1
                            status.combination_queue = f"{adaptive_completed}/{len(combo_queue)}"
                            if finding:
                                findings.append(finding)
                                _update_result_counters(status, findings)
                            live.update(build_status_panel(status, console))
                    status.adaptive_active = "no"
                    live.update(build_status_panel(status, console))

        if args.debug and not args.no_adaptive and signals:
            combo_engine = CombinationEngine(max_depth=args.combo_depth, budget=args.combo_budget)
            combo_queue = combo_engine.build_queue(
                signals=signals,
                base_plan=plan,
                fingerprint=baseline.fingerprint.summary,
                module_hit_scores=dict(telemetry.module_hit_scores),
            )
            status.adaptive_active = "yes"
            for combo in combo_queue:
                signal_case = cases[combo.signal.case_index]
                adaptive_case = build_adaptive_case(url, signal_case, combo)
                try:
                    debug_logger.adaptive(
                        signal=adaptive_case.signal_label,
                        action=f"Expanding {combo.signal.family} with {', '.join(combo.families[1:])}",
                        priority="HIGH" if combo.weight >= 520 else "MEDIUM" if combo.weight >= 390 else "LOW",
                        combination=adaptive_case.payload,
                        reason=combo.reason,
                    )
                    finding = await evaluate_case(
                        requester,
                        baseline,
                        adaptive_case,
                        status,
                        telemetry,
                        args.proxy,
                        error_categories,
                        confirm=True,
                    )
                except Exception as exc:  # noqa: BLE001
                    status.errors += 1
                    _record_error(error_categories, exc)
                    diagnostic = diagnostic_from_exception(exc)
                    debug_logger.error(diagnostic)
                    continue
                if finding:
                    findings.append(finding)
                    _update_result_counters(status, findings)
            status.adaptive_active = "no"

        elapsed = perf_counter() - started
        status.status = f"completed in {elapsed:.1f}s"

    duration = elapsed
    telemetry_data = {
            "interesting_payloads": telemetry.interesting_payloads,
            "top_scoring_payloads": telemetry.top_scoring_payloads,
            "payload_family_hits": dict(telemetry.payload_family_hits),
            "module_hit_scores": dict(telemetry.module_hit_scores),
            "errors": error_categories,
            "adaptive": {
                "enabled": not args.no_adaptive,
                "combo_budget": args.combo_budget,
                "combo_depth": args.combo_depth,
                "signals": [
                    {
                        "module": signal.module,
                        "family": signal.family,
                        "payload": signal.payload,
                        "score": signal.score,
                        "signals": signal.signals,
                    }
                    for signal in signals
                ],
                "confirmed_hits": status.confirmed_hits,
            },
        }
    report_data = build_report_data(
        target=url,
        baseline=baseline,
        findings=findings,
        telemetry=telemetry_data,
        modules_run=sorted(selected_modules(args)),
        total_requests=status.requests_sent,
        errors=status.errors,
        duration=duration,
    )
    json_output = None if args.html and args.output and args.output.lower().endswith(".html") else args.output
    html_output = args.output if args.html and args.output and args.output.lower().endswith(".html") else None
    json_path = save_json_report(report_data, json_output)
    html_path = save_html_report(report_data, html_output) if args.html else None

    console.print()
    console.print(
        summary_panel(
            target=url,
            fingerprint=baseline.fingerprint.summary,
            requests=status.requests_sent,
            interesting=len([finding for finding in findings if not finding.false_positive]),
            confirmed=len([finding for finding in findings if finding.confirmed]),
            false_positives=len([finding for finding in findings if finding.false_positive]),
            errors=status.errors,
            duration=duration,
        )
    )
    console.print(baseline_table(baseline))
    console.print(findings_table(findings))
    if args.debug:
        confirmation_reasons = [
            {
                "payload": finding.payload,
                "module": finding.module,
                "confirmation_status": finding.confirmation_status,
                "evidence_verdict": finding.evidence_verdict,
                "reason": finding.reason,
                "signals": finding.signals,
            }
            for finding in findings
        ]
        console.print(Syntax(json.dumps(confirmation_reasons, indent=2), "json", word_wrap=True))
    report_message = f"JSON report saved: {json_path}"
    if html_path:
        report_message += f"\nHTML report saved: {html_path}"
    console.print(Panel(report_message, border_style="green", expand=True))

    if args.json:
        console.print(Syntax(json.dumps(report_data, indent=2), "json", word_wrap=True))

    return 0


def cli(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console()
    try:
        return asyncio.run(run_scan(args, console))
    except ValueError as exc:
        parser.error(str(exc))
        return 2
    except KeyboardInterrupt:
        console.print(Panel("Scan interrupted by user", border_style="yellow"))
        return 130


if __name__ == "__main__":
    sys.exit(cli())
