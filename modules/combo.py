"""Combination module for selected high-signal overrides."""

from __future__ import annotations

from config import PAYLOAD_DIR
from modules.common import load_payloads, merge_headers
from modules.path import mutate_url


def _parse_override(line: str) -> dict[str, str]:
    if ":" not in line:
        return {}
    key, value = line.split(":", 1)
    return {key.strip(): value.strip()}


def build_payloads(url: str, base_headers: dict[str, str]) -> list[tuple[str, str, dict[str, str]]]:
    overrides = [_parse_override(line) for line in load_payloads(PAYLOAD_DIR / "overrides.txt")]
    path_mutations = ["/%2e/{path}", "/{path}/.", "/{path}//"]
    payloads: list[tuple[str, str, dict[str, str]]] = []
    for override in overrides:
        if not override:
            continue
        label = ", ".join(f"{key}: {value}" for key, value in override.items())
        payloads.append((label, url, merge_headers(base_headers, override)))
        for mutation in path_mutations:
            payloads.append((f"{label} + {mutation}", mutate_url(url, mutation), merge_headers(base_headers, override)))
    return payloads

