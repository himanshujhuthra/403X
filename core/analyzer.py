"""Body, title, redirect, and false-positive analysis."""

from __future__ import annotations

from dataclasses import dataclass, field

from core.baseline import ResponseProfile


LOGIN_TOKENS = ("login", "sign in", "signin", "username", "password", "type=\"password\"", "csrf")
ADMIN_TOKENS = ("admin", "administrator", "root", "private", "manage")
DASHBOARD_TOKENS = ("dashboard", "control panel", "console", "overview", "settings")
PROFILE_TOKENS = ("profile", "account", "logout", "session", "preferences")
ERROR_TOKENS = ("error", "exception", "stack trace", "not found", "bad request")
BLOCK_TOKENS = ("access denied", "forbidden", "request blocked", "blocked", "not authorized", "unauthorized")
CAPTCHA_TOKENS = ("captcha", "recaptcha", "hcaptcha", "verify you are human")
CHALLENGE_TOKENS = ("checking your browser", "javascript challenge", "attention required", "security check")
WAF_TOKENS = (
    "cloudflare",
    "incapsula",
    "imperva",
    "akamai",
    "aws waf",
    "request blocked",
    "ray id",
    "sucuri",
    "barracuda",
)


@dataclass(slots=True)
class BodyAnalysis:
    login_form: bool = False
    admin_keywords: list[str] = field(default_factory=list)
    dashboard_keywords: list[str] = field(default_factory=list)
    user_profile_keywords: list[str] = field(default_factory=list)
    error_page: bool = False
    block_page: bool = False
    captcha_page: bool = False
    challenge_page: bool = False
    waf_signatures: list[str] = field(default_factory=list)

    @property
    def keyword_pattern(self) -> tuple[bool, bool, bool, bool, bool, bool]:
        return (
            self.login_form,
            bool(self.admin_keywords),
            bool(self.dashboard_keywords),
            bool(self.user_profile_keywords),
            self.block_page,
            self.challenge_page or self.captcha_page,
        )


@dataclass(slots=True)
class TitleAnalysis:
    title: str
    is_access_denied: bool
    is_login: bool
    is_admin: bool
    is_dashboard: bool
    is_challenge: bool


@dataclass(slots=True)
class RedirectAnalysis:
    target: str | None
    is_login_redirect: bool
    is_admin_redirect: bool
    is_dashboard_redirect: bool
    is_challenge_redirect: bool


@dataclass(slots=True)
class ResponseAnalysis:
    body: BodyAnalysis
    title: TitleAnalysis
    redirect: RedirectAnalysis
    false_positive_reasons: list[str]

    @property
    def is_false_positive(self) -> bool:
        return bool(self.false_positive_reasons)


def analyze_response(profile: ResponseProfile) -> ResponseAnalysis:
    body_text = f"{profile.title} {profile.body_snippet}".lower()
    redirect_target = (profile.redirect_target or "").lower()
    title = profile.title.lower()

    body = BodyAnalysis(
        login_form=any(token in body_text for token in LOGIN_TOKENS),
        admin_keywords=_matches(body_text, ADMIN_TOKENS),
        dashboard_keywords=_matches(body_text, DASHBOARD_TOKENS),
        user_profile_keywords=_matches(body_text, PROFILE_TOKENS),
        error_page=any(token in body_text for token in ERROR_TOKENS),
        block_page=any(token in body_text for token in BLOCK_TOKENS),
        captcha_page=any(token in body_text for token in CAPTCHA_TOKENS),
        challenge_page=any(token in body_text for token in CHALLENGE_TOKENS),
        waf_signatures=_matches(body_text, WAF_TOKENS),
    )
    title_analysis = TitleAnalysis(
        title=profile.title,
        is_access_denied=any(token in title for token in ("access denied", "forbidden", "unauthorized")),
        is_login=any(token in title for token in ("login", "sign in", "signin")),
        is_admin="admin" in title,
        is_dashboard="dashboard" in title,
        is_challenge=any(token in title for token in ("attention required", "challenge", "captcha")),
    )
    redirect = RedirectAnalysis(
        target=profile.redirect_target,
        is_login_redirect=any(token in redirect_target for token in ("/login", "/signin", "/auth", "/account/login")),
        is_admin_redirect="/admin" in redirect_target,
        is_dashboard_redirect="/dashboard" in redirect_target,
        is_challenge_redirect=any(token in redirect_target for token in ("captcha", "challenge", "cloudflare")),
    )
    false_positive_reasons = false_positive_reasons_for(profile, body, title_analysis, redirect)
    return ResponseAnalysis(body=body, title=title_analysis, redirect=redirect, false_positive_reasons=false_positive_reasons)


def false_positive_reasons_for(
    profile: ResponseProfile,
    body: BodyAnalysis,
    title: TitleAnalysis,
    redirect: RedirectAnalysis,
) -> list[str]:
    reasons: list[str] = []
    if profile.status_code == 200 and (body.block_page or title.is_access_denied):
        reasons.append("HTTP 200 contains block/denied page indicators")
    if body.captcha_page:
        reasons.append("captcha page detected")
    if body.challenge_page or title.is_challenge or redirect.is_challenge_redirect:
        reasons.append("JavaScript/WAF challenge detected")
    if body.waf_signatures and (body.block_page or body.challenge_page or body.captcha_page):
        reasons.append("known WAF block signature detected: " + ", ".join(body.waf_signatures[:4]))
    if redirect.is_login_redirect:
        reasons.append("redirect points to login/auth flow")
    return reasons


def _matches(text: str, tokens: tuple[str, ...]) -> list[str]:
    return [token for token in tokens if token in text]

