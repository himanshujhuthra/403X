"""Domain-specific errors and user-facing diagnostics."""

from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass(slots=True)
class Diagnostic:
    title: str
    reasons: list[str]
    next_steps: list[str]
    level: str = "ERROR"


class ScannerError(Exception):
    """Base scanner exception with a structured diagnostic."""

    def __init__(self, diagnostic: Diagnostic) -> None:
        self.diagnostic = diagnostic
        super().__init__(diagnostic.title)


def diagnostic_from_exception(exc: Exception) -> Diagnostic:
    """Convert low-level httpx/network exceptions into helpful guidance."""

    if isinstance(exc, httpx.ProxyError):
        return Diagnostic(
            title="Proxy unreachable",
            reasons=["proxy host is down", "proxy credentials are invalid", "proxy URL is malformed"],
            next_steps=["verify proxy", "remove proxy", "try a direct request"],
        )
    if isinstance(exc, httpx.ConnectTimeout | httpx.ReadTimeout | httpx.TimeoutException):
        return Diagnostic(
            title="Request timed out",
            reasons=["target is slow", "network issue", "target is throttling requests"],
            next_steps=["increase timeout", "reduce concurrency", "enable --safe"],
        )
    if isinstance(exc, httpx.ConnectError):
        message = str(exc).lower()
        if "certificate" in message or "ssl" in message:
            return Diagnostic(
                title="SSL validation failed",
                reasons=["expired certificate", "self-signed certificate", "TLS interception"],
                next_steps=["verify the target certificate", "use a trusted endpoint"],
            )
        if "name or service not known" in message or "getaddrinfo" in message:
            return Diagnostic(
                title="Could not resolve domain",
                reasons=["wrong domain", "DNS issue", "target offline"],
                next_steps=["verify URL", "check DNS", "retry later"],
            )
        return Diagnostic(
            title="Connection failed",
            reasons=["target refused connection", "network route failed", "firewall blocked the request"],
            next_steps=["verify URL", "check network connectivity", "retry with lower concurrency"],
        )
    if isinstance(exc, httpx.TooManyRedirects):
        return Diagnostic(
            title="Too many redirects",
            reasons=["redirect loop", "authentication redirect chain", "misconfigured target"],
            next_steps=["inspect redirect target", "disable aggressive modules", "try the final URL directly"],
        )
    return Diagnostic(
        title=exc.__class__.__name__,
        reasons=[str(exc) or "unexpected runtime error"],
        next_steps=["retry with --debug", "reduce concurrency", "verify the target URL"],
    )

