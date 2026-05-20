"""Evidence construction for validated findings."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from core.analyzer import ResponseAnalysis
from core.baseline import ResponseProfile
from core.diff import DiffResult


def build_request_evidence(
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    proxy: str | None,
    http_version: str | None = None,
) -> dict[str, Any]:
    return {
        "method": method,
        "url": url,
        "headers": headers,
        "body": None,
        "http_version": http_version or headers.get("X-HTTP-Version") or "default",
        "proxy": proxy,
    }


def build_response_evidence(profile: ResponseProfile) -> dict[str, Any]:
    return {
        "status": profile.status_code,
        "headers": profile.headers,
        "content_length": profile.content_length,
        "title": profile.title,
        "body_hash": profile.body_hash,
        "redirect": profile.redirect_target,
        "body_snippet": profile.body_snippet,
    }


def build_diff_evidence(
    *,
    baseline: ResponseProfile,
    current: ResponseProfile,
    diff: DiffResult,
) -> dict[str, Any]:
    return {
        "baseline_status": baseline.status_code,
        "new_status": current.status_code,
        "baseline_title": baseline.title,
        "new_title": current.title,
        "baseline_hash": baseline.body_hash,
        "new_hash": current.body_hash,
        "baseline_length": baseline.content_length,
        "new_length": current.content_length,
        "baseline_redirect": baseline.redirect_target,
        "new_redirect": current.redirect_target,
        "keyword_differences": {
            "keywords_found": diff.keywords_found,
            "login_form_detected": diff.login_form_detected,
            "admin_keyword_detected": diff.admin_keyword_detected,
            "dashboard_keyword_detected": diff.dashboard_keyword_detected,
        },
        "changed": {
            "status": diff.status_changed,
            "length": diff.length_changed,
            "title": diff.title_changed,
            "hash": diff.hash_changed,
            "redirect": diff.redirect_changed,
            "headers": diff.headers_changed,
        },
    }


def build_finding_evidence(
    *,
    target: str,
    module: str,
    payload: str,
    request: dict[str, Any],
    response: dict[str, Any],
    baseline: ResponseProfile,
    diff: dict[str, Any],
    analysis: ResponseAnalysis,
    reason: str,
    score: int,
    confidence: str,
    confirmation_status: str,
) -> dict[str, Any]:
    return {
        "target": target,
        "module": module,
        "payload": payload,
        "request": request,
        "response": response,
        "baseline": {
            "status": baseline.status_code,
            "title": baseline.title,
            "body_hash": baseline.body_hash,
            "content_length": baseline.content_length,
            "redirect": baseline.redirect_target,
            "body_snippet": baseline.body_snippet,
        },
        "score": score,
        "confidence": confidence,
        "confirmed": confirmation_status == "CONFIRMED",
        "reason": reason,
        "evidence": {
            "diff": diff,
            "analysis": asdict(analysis),
            "screenshot_prep": {
                "final_request": request,
                "final_response_summary": response,
                "proof_snippet": response.get("body_snippet", ""),
            },
        },
    }
