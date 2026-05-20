"""Header-based bypass payloads."""

from __future__ import annotations

from dataclasses import dataclass

from config import PAYLOAD_DIR
from modules.common import load_payloads, merge_headers


@dataclass(slots=True)
class HeaderPayload:
    label: str
    headers: dict[str, str]


def _parse_payload(line: str) -> HeaderPayload:
    if ":" not in line:
        return HeaderPayload(label=line, headers={line: "127.0.0.1"})
    key, value = line.split(":", 1)
    key = key.strip()
    value = value.strip()
    return HeaderPayload(label=f"{key}: {value}", headers={key: value})


def build_payloads(base_headers: dict[str, str]) -> list[tuple[str, str, dict[str, str]]]:
    payloads: list[tuple[str, str, dict[str, str]]] = []
    for line in load_payloads(PAYLOAD_DIR / "headers.txt"):
        item = _parse_payload(line)
        payloads.append(("header", item.label, merge_headers(base_headers, item.headers)))
    return payloads

