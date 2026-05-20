"""Path mutation payloads."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from config import PAYLOAD_DIR
from modules.common import load_payloads


def mutate_url(url: str, mutation: str) -> str:
    parts = urlsplit(url)
    base_path = parts.path or "/"

    if "{path}" in mutation:
        new_path = mutation.replace("{path}", base_path.lstrip("/"))
    elif mutation.startswith("?"):
        new_path = base_path
        return urlunsplit((parts.scheme, parts.netloc, new_path, mutation[1:], parts.fragment))
    elif mutation.startswith("/"):
        new_path = mutation
    else:
        new_path = f"{base_path.rstrip('/')}/{mutation}"

    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


def build_payloads(url: str) -> list[tuple[str, str]]:
    return [(mutation, mutate_url(url, mutation)) for mutation in load_payloads(PAYLOAD_DIR / "paths.txt")]

