"""Baseline response capture."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from core.fingerprint import Fingerprint, detect_fingerprint
from core.requester import AsyncRequester, ResponseSnapshot


TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


@dataclass(slots=True)
class ResponseProfile:
    url: str
    method: str
    status_code: int
    content_length: int
    title: str
    body_hash: str
    headers: dict[str, str]
    redirect_target: str | None
    body_snippet: str
    fingerprint: Fingerprint


def extract_title(html: str) -> str:
    match = TITLE_RE.search(html)
    if not match:
        return ""
    return " ".join(match.group(1).split())[:120]


def hash_body(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()


def profile_response(snapshot: ResponseSnapshot) -> ResponseProfile:
    text = snapshot.text or ""
    return ResponseProfile(
        url=snapshot.url,
        method=snapshot.method,
        status_code=snapshot.status_code,
        content_length=len(text.encode("utf-8", errors="ignore")),
        title=extract_title(text),
        body_hash=hash_body(text),
        headers=snapshot.headers,
        redirect_target=snapshot.redirect_target,
        body_snippet=" ".join(text[:2000].split()),
        fingerprint=detect_fingerprint(snapshot.headers, snapshot.redirect_target),
    )


async def collect_baseline(requester: AsyncRequester, url: str, headers: dict[str, str] | None = None) -> ResponseProfile:
    snapshot = await requester.request(url, method="GET", headers=headers or {})
    profile = profile_response(snapshot)
    requester.debug_logger.response(
        status=profile.status_code,
        headers=profile.headers,
        body_size=profile.content_length,
        body_hash=profile.body_hash,
        title=profile.title,
        redirect=profile.redirect_target,
    )
    return profile
