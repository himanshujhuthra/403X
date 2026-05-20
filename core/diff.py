"""Response comparison and verdict generation."""

from __future__ import annotations

from dataclasses import dataclass

from config import ADMIN_KEYWORDS, BLOCKED_STATUS_CODES, INTERESTING_STATUS_CODES
from core.baseline import ResponseProfile
from core.scorer import Score, score_diff


@dataclass(slots=True)
class DiffResult:
    status_changed: bool
    length_changed: bool
    title_changed: bool
    hash_changed: bool
    redirect_changed: bool
    headers_changed: bool
    keywords_found: list[str]
    login_form_detected: bool
    admin_keyword_detected: bool
    dashboard_keyword_detected: bool
    score: Score
    verdict: str


def _length_changed(base: int, current: int) -> bool:
    if base == current:
        return False
    if base == 0:
        return current > 0
    delta = abs(current - base) / max(base, 1)
    return delta >= 0.08 or abs(current - base) >= 120


def compare_response(baseline: ResponseProfile, current: ResponseProfile) -> DiffResult:
    lowered = f"{current.title} {current.body_snippet}".lower()
    keywords = [keyword for keyword in ADMIN_KEYWORDS if keyword in lowered]
    login_form_detected = any(token in lowered for token in ("type=\"password\"", "name=\"password\"", "login", "sign in"))
    admin_keyword_detected = any(token in lowered for token in ("admin", "administrator", "root", "private"))
    dashboard_keyword_detected = any(token in lowered for token in ("dashboard", "control panel", "console", "overview"))

    status_changed = current.status_code != baseline.status_code
    length_changed = _length_changed(baseline.content_length, current.content_length)
    title_changed = current.title != baseline.title
    hash_changed = current.body_hash != baseline.body_hash
    redirect_changed = current.redirect_target != baseline.redirect_target
    headers_changed = _important_headers(current.headers) != _important_headers(baseline.headers)

    score = score_diff(
        status_changed=status_changed,
        length_changed=length_changed,
        hash_changed=hash_changed,
        title_changed=title_changed,
        keyword_detected=bool(keywords or login_form_detected or admin_keyword_detected or dashboard_keyword_detected),
        redirect_changed=redirect_changed,
    )

    if current.status_code in INTERESTING_STATUS_CODES and baseline.status_code in BLOCKED_STATUS_CODES and score.value >= 90:
        verdict = "High Confidence Bypass"
    elif current.status_code in INTERESTING_STATUS_CODES and score.value >= 50:
        verdict = "Possible Bypass"
    elif score.value >= 50 or redirect_changed or headers_changed or keywords:
        verdict = "Interesting"
    else:
        verdict = "Normal"

    return DiffResult(
        status_changed=status_changed,
        length_changed=length_changed,
        title_changed=title_changed,
        hash_changed=hash_changed,
        redirect_changed=redirect_changed,
        headers_changed=headers_changed,
        keywords_found=keywords,
        login_form_detected=login_form_detected,
        admin_keyword_detected=admin_keyword_detected,
        dashboard_keyword_detected=dashboard_keyword_detected,
        score=score,
        verdict=verdict,
    )


def _important_headers(headers: dict[str, str]) -> dict[str, str]:
    interesting = {
        "server",
        "location",
        "content-type",
        "content-length",
        "set-cookie",
        "www-authenticate",
        "x-cache",
        "x-served-by",
        "cf-cache-status",
    }
    return {key.lower(): value for key, value in headers.items() if key.lower() in interesting}
