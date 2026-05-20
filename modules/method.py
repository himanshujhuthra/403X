"""HTTP method bypass payloads."""

from __future__ import annotations

from config import PAYLOAD_DIR
from modules.common import load_payloads


def build_payloads() -> list[str]:
    return load_payloads(PAYLOAD_DIR / "methods.txt")

