"""Shared module helpers."""

from __future__ import annotations

from pathlib import Path


def load_payloads(path: Path) -> list[str]:
    if not path.exists():
        return []
    payloads: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        value = line.strip()
        if value and not value.startswith("#"):
            payloads.append(value)
    return payloads


def merge_headers(base: dict[str, str], extra: dict[str, str]) -> dict[str, str]:
    merged = dict(base)
    merged.update(extra)
    return merged

