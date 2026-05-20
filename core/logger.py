"""Rich-backed logging helpers."""

from __future__ import annotations

from rich.console import Console, Group
from rich.panel import Panel
from rich.syntax import Syntax
from rich.text import Text

from core.errors import Diagnostic


class DebugLogger:
    def __init__(self, console: Console, enabled: bool = False) -> None:
        self.console = console
        self.enabled = enabled

    def request(self, *, url: str, method: str, headers: dict[str, str], proxy: str | None) -> None:
        if not self.enabled:
            return
        body = {
            "URL": url,
            "Method": method,
            "Headers": headers,
            "Body": None,
            "Proxy": proxy,
        }
        self.console.print(Panel(Syntax(str(body), "python", word_wrap=True), title="REQUEST", border_style="cyan"))

    def response(
        self,
        *,
        status: int,
        headers: dict[str, str],
        body_size: int,
        body_hash: str,
        title: str,
        redirect: str | None,
    ) -> None:
        if not self.enabled:
            return
        body = {
            "Status": status,
            "Headers": headers,
            "Body Size": body_size,
            "Hash": body_hash,
            "Title": title,
            "Redirect": redirect,
        }
        self.console.print(Panel(Syntax(str(body), "python", word_wrap=True), title="RESPONSE", border_style="green"))

    def error(self, diagnostic: Diagnostic) -> None:
        if not self.enabled:
            return
        parts = [
            Text(diagnostic.title, style="bold red"),
            Text("\nPossible reasons:", style="bold"),
            *[Text(f"- {reason}") for reason in diagnostic.reasons],
            Text("\nNext steps:", style="bold"),
            *[Text(f"- {step}") for step in diagnostic.next_steps],
        ]
        self.console.print(Panel(Group(*parts), title=diagnostic.level, border_style="red"))

    def analysis(
        self,
        *,
        module: str,
        family: str,
        payload: str,
        score: int,
        severity: str,
        verdict: str,
        signals: list[str],
        priority_reason: str,
    ) -> None:
        if not self.enabled:
            return
        body = {
            "Payload Family": family,
            "Module": module,
            "Payload": payload,
            "Score": score,
            "Severity": severity,
            "Verdict": verdict,
            "Signals": signals,
            "Why Prioritized": priority_reason,
        }
        self.console.print(Panel(Syntax(str(body), "python", word_wrap=True), title="ANALYSIS", border_style="magenta"))

    def adaptive(
        self,
        *,
        signal: str,
        action: str,
        priority: str,
        combination: str,
        reason: str,
    ) -> None:
        if not self.enabled:
            return
        body = {
            "Signal detected": signal,
            "Adaptive action": action,
            "Priority": priority,
            "Current combination": combination,
            "Reason": reason,
        }
        self.console.print(Panel(Syntax(str(body), "python", word_wrap=True), title="ADAPTIVE", border_style="blue"))
