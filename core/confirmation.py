"""Confirmation and final validation logic."""

from __future__ import annotations

from dataclasses import dataclass

from core.analyzer import ResponseAnalysis, analyze_response
from core.baseline import ResponseProfile
from core.diff import DiffResult, compare_response


@dataclass(slots=True)
class ConfirmationResult:
    status: str
    confidence: str
    evidence_verdict: str
    reason: str
    confirmed: bool
    false_positive: bool
    analysis: ResponseAnalysis
    confirmation_profile: ResponseProfile | None = None
    confirmation_diff: DiffResult | None = None


def validate_finding(
    *,
    baseline: ResponseProfile,
    first_profile: ResponseProfile,
    first_diff: DiffResult,
    confirmation_profile: ResponseProfile | None,
) -> ConfirmationResult:
    analysis = analyze_response(first_profile)
    if analysis.is_false_positive:
        return ConfirmationResult(
            status="FALSE_POSITIVE",
            confidence="LOW",
            evidence_verdict="FALSE POSITIVE",
            reason="; ".join(analysis.false_positive_reasons),
            confirmed=False,
            false_positive=True,
            analysis=analysis,
            confirmation_profile=confirmation_profile,
        )

    if confirmation_profile is None:
        return ConfirmationResult(
            status="MANUAL_REVIEW",
            confidence=_confidence_from_diff(first_diff, confirmed=False),
            evidence_verdict="MANUAL REVIEW",
            reason="confirmation request was not available",
            confirmed=False,
            false_positive=False,
            analysis=analysis,
        )

    confirmation_diff = compare_response(baseline, confirmation_profile)
    confirmation_analysis = analyze_response(confirmation_profile)
    if confirmation_analysis.is_false_positive:
        return ConfirmationResult(
            status="FALSE_POSITIVE",
            confidence="LOW",
            evidence_verdict="FALSE POSITIVE",
            reason="confirmation response matched false-positive filter: "
            + "; ".join(confirmation_analysis.false_positive_reasons),
            confirmed=False,
            false_positive=True,
            analysis=confirmation_analysis,
            confirmation_profile=confirmation_profile,
            confirmation_diff=confirmation_diff,
        )

    stable = _stable_pattern(first_profile, first_diff, confirmation_profile, confirmation_diff)
    if stable:
        return ConfirmationResult(
            status="CONFIRMED",
            confidence=_confidence_from_diff(first_diff, confirmed=True),
            evidence_verdict="CONFIRMED BYPASS" if first_diff.score.value >= 70 else "CONFIRMED INTERESTING",
            reason=_confirmation_reason(first_diff, confirmation_diff, confirmation_profile),
            confirmed=True,
            false_positive=False,
            analysis=confirmation_analysis,
            confirmation_profile=confirmation_profile,
            confirmation_diff=confirmation_diff,
        )

    return ConfirmationResult(
        status="UNSTABLE",
        confidence="MEDIUM" if first_diff.score.value >= 70 else "LOW",
        evidence_verdict="UNSTABLE / NEED MANUAL REVIEW",
        reason="confirmation response did not repeat the same status/title/hash/redirect pattern",
        confirmed=False,
        false_positive=False,
        analysis=confirmation_analysis,
        confirmation_profile=confirmation_profile,
        confirmation_diff=confirmation_diff,
    )


def _stable_pattern(
    first_profile: ResponseProfile,
    first_diff: DiffResult,
    second_profile: ResponseProfile,
    second_diff: DiffResult,
) -> bool:
    return (
        second_profile.status_code == first_profile.status_code
        and second_profile.title == first_profile.title
        and second_profile.redirect_target == first_profile.redirect_target
        and second_diff.status_changed == first_diff.status_changed
        and second_diff.length_changed == first_diff.length_changed
        and second_diff.title_changed == first_diff.title_changed
        and second_diff.hash_changed == first_diff.hash_changed
        and second_diff.redirect_changed == first_diff.redirect_changed
        and second_diff.login_form_detected == first_diff.login_form_detected
        and second_diff.admin_keyword_detected == first_diff.admin_keyword_detected
        and second_diff.dashboard_keyword_detected == first_diff.dashboard_keyword_detected
        and second_diff.verdict != "Normal"
    )


def _confidence_from_diff(diff: DiffResult, *, confirmed: bool) -> str:
    score = diff.score.value + (30 if confirmed else 0)
    if score >= 110:
        return "HIGH"
    if score >= 60:
        return "MEDIUM"
    return "LOW"


def _confirmation_reason(first_diff: DiffResult, confirmation_diff: DiffResult, profile: ResponseProfile) -> str:
    reasons = []
    if first_diff.status_changed and confirmation_diff.status_changed:
        reasons.append("status changed and repeated")
    if first_diff.length_changed and confirmation_diff.length_changed:
        reasons.append("length pattern repeated")
    if first_diff.title_changed and confirmation_diff.title_changed:
        reasons.append("title change repeated")
    if first_diff.hash_changed and confirmation_diff.hash_changed:
        reasons.append("hash behavior repeated")
    if first_diff.redirect_changed and confirmation_diff.redirect_changed:
        reasons.append(f"redirect behavior repeated: {profile.redirect_target}")
    if first_diff.login_form_detected and confirmation_diff.login_form_detected:
        reasons.append("login/auth pattern repeated")
    if first_diff.admin_keyword_detected and confirmation_diff.admin_keyword_detected:
        reasons.append("admin keyword repeated")
    if first_diff.dashboard_keyword_detected and confirmation_diff.dashboard_keyword_detected:
        reasons.append("dashboard keyword repeated")
    return "; ".join(reasons) or "confirmation behavior repeated"

