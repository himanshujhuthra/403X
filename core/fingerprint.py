"""Technology fingerprint detection from response headers."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class Fingerprint:
    technologies: list[str]
    signals: list[str]

    @property
    def summary(self) -> str:
        return ", ".join(self.technologies) if self.technologies else "Unknown"


def detect_fingerprint(headers: dict[str, str], redirect_target: str | None = None) -> Fingerprint:
    normalized = {key.lower(): value.lower() for key, value in headers.items()}
    joined = " ".join(f"{key}: {value}" for key, value in normalized.items())
    if redirect_target:
        joined = f"{joined} redirect: {redirect_target.lower()}"
    technologies: list[str] = []
    signals: list[str] = []

    checks = {
        "Cloudflare": ("cloudflare", "cf-ray", "cf-cache-status"),
        "Akamai": ("akamai", "akamai-ghost", "x-akamai"),
        "nginx": ("nginx",),
        "Apache": ("apache",),
        "IIS": ("microsoft-iis", "asp.net", "x-powered-by: asp.net"),
        "Fastly": ("fastly", "x-served-by", "x-cache-hits"),
        "AWS ALB": ("awselb", "awsalb", "x-amzn-trace-id", "elb"),
    }

    for name, needles in checks.items():
        matched = [needle for needle in needles if needle in joined]
        if matched:
            technologies.append(name)
            signals.extend(matched)

    waf_signatures = {
        "Cloudflare": ("__cf_bm", "cf_clearance", "cloudflare"),
        "Akamai": ("ak_bmsc", "bm_sv", "akamai"),
        "AWS ALB": ("awselb", "awsalb"),
        "Fastly": ("fastly",),
    }
    for name, needles in waf_signatures.items():
        if name not in technologies and any(needle in joined for needle in needles):
            technologies.append(name)
            signals.append(f"cookie/waf:{name}")

    return Fingerprint(technologies=technologies, signals=signals)
