"""Payload loading, metadata enrichment, and smart scan planning."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from config import PAYLOAD_DIR
from core.payload_manager import SECTION_LINES


STAGE_BY_MODULE = {
    "header": 1,
    "path": 1,
    "method": 1,
    "verb_override": 2,
    "port": 2,
    "protocol": 2,
    "http_version": 2,
    "extension": 2,
    "case": 2,
    "alternate": 3,
    "traversal": 3,
    "semicolon": 3,
    "encode": 3,
    "query": 3,
    "host": 3,
    "combo": 4,
}

FINGERPRINT_FAMILY_BOOSTS = {
    "iis": {
        "rewrite-header": 120,
        "semicolon": 110,
        "extension": 100,
        "traversal": 90,
        "encoding": 80,
    },
    "nginx": {
        "path-normalization": 120,
        "slash": 115,
        "encoding": 100,
        "traversal": 90,
        "host-routing": 80,
    },
    "cloudflare": {
        "trust-header": 120,
        "proto-header": 110,
        "host-routing": 100,
        "path-normalization": 90,
        "encoding": 80,
    },
    "apache": {
        "path-normalization": 120,
        "extension": 100,
        "host-routing": 90,
        "traversal": 80,
    },
    "akamai": {
        "trust-header": 110,
        "host-routing": 100,
        "encoding": 90,
        "path-normalization": 80,
    },
    "fastly": {
        "host-routing": 110,
        "proto-header": 100,
        "trust-header": 90,
        "path-normalization": 80,
    },
    "aws alb": {
        "proto-header": 110,
        "host-routing": 100,
        "trust-header": 90,
        "port": 80,
    },
    "unknown": {
        "trust-header": 90,
        "path-normalization": 90,
        "method": 80,
        "rewrite-header": 80,
        "encoding": 70,
        "traversal": 70,
    },
}

DEFAULT_META = {
    "headers.txt": ("header", "trust-header", "header,ip,origin", "MEDIUM", "header", 70),
    "paths.txt": ("path", "path-normalization", "path,slash,normalization", "MEDIUM", "path", 75),
    "methods.txt": ("method", "method", "verb,http", "LOW", "method", 65),
    "overrides.txt": ("header", "rewrite-header", "override,rewrite", "HIGH", "verb_override,header", 80),
    "ports.txt": ("port", "port", "host,port,routing", "MEDIUM", "port,host", 55),
    "protocols.txt": ("protocol", "proto-header", "scheme,proto", "MEDIUM", "protocol", 65),
    "extensions.txt": ("extension", "extension", "suffix,filetype", "MEDIUM", "extension", 60),
    "traversal.txt": ("traversal", "traversal", "dotdot,path", "HIGH", "traversal", 75),
    "cases.txt": ("case", "case-mutation", "case,path", "LOW", "case", 50),
    "semicolon.txt": ("semicolon", "semicolon", "semicolon,path", "HIGH", "semicolon", 80),
    "encodes.txt": ("encode", "encoding", "encoding,double,mixed", "HIGH", "encode", 75),
    "queries.txt": ("query", "query-confusion", "query,cache", "LOW", "query", 45),
    "hosts.txt": ("host", "host-routing", "host,routing", "MEDIUM", "host", 65),
    "combos.txt": ("combo", "combo", "combined,advanced", "HIGH", "combo", 40),
}


@dataclass(slots=True)
class Payload:
    value: str
    source: str
    category: str
    family: str
    tags: list[str]
    severity: str
    modules: list[str]
    priority: int


@dataclass(slots=True)
class PlannedPayload:
    payload: Payload
    module: str
    stage: int
    effective_priority: int
    priority_reason: str


@dataclass(slots=True)
class PayloadTelemetry:
    interesting_payloads: list[str] = field(default_factory=list)
    top_scoring_payloads: list[tuple[int, str, str]] = field(default_factory=list)
    payload_family_hits: Counter[str] = field(default_factory=Counter)
    module_hit_scores: defaultdict[str, int] = field(default_factory=lambda: defaultdict(int))

    def record_hit(self, planned: PlannedPayload, score: int) -> None:
        label = planned.payload.value
        self.interesting_payloads.append(label)
        self.top_scoring_payloads.append((score, planned.module, label))
        self.top_scoring_payloads.sort(key=lambda item: item[0], reverse=True)
        del self.top_scoring_payloads[10:]
        self.payload_family_hits[planned.payload.family] += 1
        self.module_hit_scores[planned.module] += score

    def record_case_hit(self, *, module: str, family: str, payload: str, score: int) -> None:
        self.interesting_payloads.append(payload)
        self.top_scoring_payloads.append((score, module, payload))
        self.top_scoring_payloads.sort(key=lambda item: item[0], reverse=True)
        del self.top_scoring_payloads[10:]
        self.payload_family_hits[family] += 1
        self.module_hit_scores[module] += score


def _parse_meta(raw: str, source: str) -> Payload:
    default = DEFAULT_META[source]
    parts = [part.strip() for part in raw.split("|")]
    value = parts[0]
    meta = {
        "category": default[0],
        "family": default[1],
        "tags": default[2],
        "severity": default[3],
        "modules": default[4],
        "priority": str(default[5]),
    }
    for part in parts[1:]:
        if "=" in part:
            key, val = part.split("=", 1)
            meta[key.strip().lower()] = val.strip()
    if source in {"headers.txt", "overrides.txt"} and len(parts) == 1:
        inferred = _infer_header_family(value)
        if inferred:
            meta["family"] = inferred[0]
            meta["tags"] = inferred[1]
            meta["severity"] = inferred[2]
    return Payload(
        value=value,
        source=source,
        category=meta["category"],
        family=meta["family"],
        tags=[tag.strip() for tag in meta["tags"].split(",") if tag.strip()],
        severity=meta["severity"].upper(),
        modules=[module.strip() for module in meta["modules"].split(",") if module.strip()],
        priority=int(meta["priority"]),
    )


def _infer_header_family(value: str) -> tuple[str, str, str] | None:
    key = value.split(":", 1)[0].strip().lower()
    if key in {
        "x-original-url",
        "x-rewrite-url",
        "x-forwarded-uri",
        "x-forwarded-path",
        "x-original-uri",
        "request-uri",
        "x-request-uri",
        "uri",
        "url",
        "x-url",
        "x-proxy-url",
        "x-accel-redirect",
        "destination",
    }:
        return ("rewrite-header", "header,rewrite,override", "HIGH")
    if key in {"host", "x-forwarded-host", "x-host", "base-url", "proxy-host", "x-proxy-host"}:
        return ("host-routing", "header,host,routing", "MEDIUM")
    if key in {
        "x-forwarded-proto",
        "x-forwarded-scheme",
        "x-scheme",
        "front-end-https",
        "x-forwarded-ssl",
        "x-url-scheme",
        "x-https",
        "x-forwarded-protocol",
    }:
        return ("proto-header", "header,proto,scheme", "MEDIUM")
    if key.startswith("x-http-method") or key in {"x-method-override", "x-original-method", "x-override-method"}:
        return ("method", "header,method,override", "MEDIUM")
    return None


class PayloadEngine:
    def __init__(self, payload_dir: Path = PAYLOAD_DIR) -> None:
        self.payload_dir = payload_dir
        self.payloads: list[Payload] = []

    def load(self) -> list[Payload]:
        payloads: list[Payload] = []
        for filename in DEFAULT_META:
            path = self.payload_dir / filename
            if not path.exists():
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                value = line.strip()
                if not value or value.startswith("#") or value in SECTION_LINES:
                    continue
                payloads.append(_parse_meta(value, filename))
        self.payloads = payloads
        return payloads

    def plan(self, fingerprint: str, selected_modules: set[str]) -> list[PlannedPayload]:
        if not self.payloads:
            self.load()
        key = _fingerprint_key(fingerprint)
        boosts = FINGERPRINT_FAMILY_BOOSTS.get(key, FINGERPRINT_FAMILY_BOOSTS["unknown"])
        planned: list[PlannedPayload] = []

        for payload in self.payloads:
            for module in payload.modules:
                if module not in selected_modules:
                    continue
                stage = STAGE_BY_MODULE.get(module, 4)
                boost = boosts.get(payload.family, 0)
                effective_priority = payload.priority + boost
                reason = (
                    f"stage {stage}; base priority {payload.priority}; "
                    f"{key} family boost {boost} for {payload.family}"
                )
                planned.append(
                    PlannedPayload(
                        payload=payload,
                        module=module,
                        stage=stage,
                        effective_priority=effective_priority,
                        priority_reason=reason,
                    )
                )

        planned.sort(key=lambda item: (item.stage, -item.effective_priority, item.payload.family, item.payload.value))
        return planned


def _fingerprint_key(fingerprint: str) -> str:
    lowered = fingerprint.lower()
    for key in FINGERPRINT_FAMILY_BOOSTS:
        if key != "unknown" and key in lowered:
            return key
    return "unknown"
