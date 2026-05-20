"""Protocol and forwarded-proto tests."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from modules.common import merge_headers


def switch_scheme(url: str, scheme: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, parts.fragment))


def build_payloads(url: str, base_headers: dict[str, str]) -> list[tuple[str, str, dict[str, str]]]:
    payloads = [
        ("http scheme", switch_scheme(url, "http"), base_headers),
        ("https scheme", switch_scheme(url, "https"), base_headers),
        ("X-Forwarded-Proto: http", url, merge_headers(base_headers, {"X-Forwarded-Proto": "http"})),
        ("X-Forwarded-Proto: https", url, merge_headers(base_headers, {"X-Forwarded-Proto": "https"})),
        ("X-Forwarded-Ssl: on", url, merge_headers(base_headers, {"X-Forwarded-Ssl": "on"})),
        ("Front-End-Https: on", url, merge_headers(base_headers, {"Front-End-Https": "on"})),
    ]
    return payloads

