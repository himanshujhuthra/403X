"""Signal-driven adaptive combination planning.

This engine intentionally avoids cartesian expansion. It only combines payloads
that produced signals with related high-priority candidates selected from the
Phase 2 payload plan.
"""

from __future__ import annotations

from dataclasses import dataclass
from heapq import heappop, heappush
from itertools import count

from core.payload_engine import PlannedPayload


SIGNAL_LIMITS = {
    "path": 5,
    "header": 5,
    "verb_override": 5,
    "method": 3,
    "protocol": 3,
    "http_version": 3,
    "host": 5,
    "encode": 5,
    "traversal": 5,
    "semicolon": 5,
}

FAMILY_CAPS = {
    "path-normalization": 5,
    "slash": 4,
    "trust-header": 5,
    "rewrite-header": 5,
    "method": 3,
    "host-routing": 5,
    "proto-header": 3,
    "http-version": 3,
    "encoding": 5,
    "semicolon": 4,
    "traversal": 4,
}

EXPANSION_RULES = {
    "path": ("trust-header", "rewrite-header", "method", "host-routing", "proto-header", "http-version"),
    "traversal": ("trust-header", "rewrite-header", "method", "host-routing", "proto-header", "http-version"),
    "semicolon": ("rewrite-header", "trust-header", "method", "host-routing", "proto-header", "http-version"),
    "header": ("path-normalization", "method", "proto-header", "http-version", "host-routing"),
    "verb_override": ("path-normalization", "method", "proto-header", "http-version", "host-routing"),
    "method": ("trust-header", "rewrite-header", "path-normalization", "host-routing"),
    "host": ("path-normalization", "method", "proto-header", "http-version", "trust-header"),
    "encode": ("trust-header", "rewrite-header", "method", "host-routing"),
    "protocol": ("path-normalization", "trust-header", "rewrite-header", "host-routing"),
    "http_version": ("path-normalization", "trust-header", "rewrite-header", "host-routing"),
}

FINGERPRINT_COMBO_BOOSTS = {
    "iis": {
        ("path-normalization", "rewrite-header"): 70,
        ("semicolon", "rewrite-header"): 90,
        ("extension", "rewrite-header"): 55,
        ("traversal", "rewrite-header"): 60,
    },
    "nginx": {
        ("path-normalization", "encoding"): 80,
        ("path-normalization", "host-routing"): 65,
        ("encoding", "trust-header"): 45,
        ("traversal", "host-routing"): 50,
    },
    "cloudflare": {
        ("trust-header", "proto-header"): 80,
        ("trust-header", "host-routing"): 70,
        ("path-normalization", "trust-header"): 55,
        ("encoding", "trust-header"): 45,
    },
    "apache": {
        ("path-normalization", "host-routing"): 75,
        ("path-normalization", "extension"): 60,
        ("traversal", "host-routing"): 55,
    },
    "unknown": {},
}


@dataclass(slots=True)
class SignalPayload:
    case_index: int
    module: str
    family: str
    payload: str
    score: int
    signals: list[str]
    priority: int


@dataclass(slots=True)
class CombinationPlan:
    signal: SignalPayload
    additions: tuple[PlannedPayload, ...]
    weight: int
    depth: int
    reason: str

    @property
    def label(self) -> str:
        pieces = [self.signal.payload]
        pieces.extend(item.payload.value for item in self.additions)
        return " + ".join(pieces)

    @property
    def families(self) -> list[str]:
        return [self.signal.family, *[item.payload.family for item in self.additions]]


class CombinationEngine:
    def __init__(self, *, max_depth: int = 2, budget: int = 200) -> None:
        self.max_depth = max(2, min(max_depth, 3))
        self.budget = max(0, budget)

    def build_queue(
        self,
        *,
        signals: list[SignalPayload],
        base_plan: list[PlannedPayload],
        fingerprint: str,
        module_hit_scores: dict[str, int],
    ) -> list[CombinationPlan]:
        if self.budget == 0 or not signals:
            return []

        candidates = _candidates_by_family(base_plan)
        selected_signals = _limited_signals(signals)
        fingerprint_key = _fingerprint_key(fingerprint)
        queue: list[tuple[int, int, CombinationPlan]] = []
        sequence = count()
        seen: set[tuple[int, tuple[str, ...]]] = set()

        for signal in selected_signals:
            related_families = EXPANSION_RULES.get(signal.module, ())
            same_family = tuple(item for item in candidates.get(signal.family, ()) if item.payload.value != signal.payload)
            prioritized_families = (signal.family, *related_families)

            for family in prioritized_families:
                for candidate in _top_family_candidates(candidates, family):
                    if candidate.module == signal.module and candidate.payload.value == signal.payload:
                        continue
                    plan = self._make_plan(
                        signal=signal,
                        additions=(candidate,),
                        fingerprint_key=fingerprint_key,
                        module_hit_scores=module_hit_scores,
                        same_family=candidate in same_family,
                    )
                    key = _dedupe_key(plan)
                    if key not in seen:
                        seen.add(key)
                        heappush(queue, (-plan.weight, next(sequence), plan))

            if self.max_depth >= 3:
                for first_family in related_families[:3]:
                    for second_family in related_families[1:5]:
                        if first_family == second_family:
                            continue
                        first = _top_family_candidates(candidates, first_family)[:2]
                        second = _top_family_candidates(candidates, second_family)[:2]
                        for left in first:
                            for right in second:
                                if left.module == right.module and left.payload.value == right.payload.value:
                                    continue
                                plan = self._make_plan(
                                    signal=signal,
                                    additions=(left, right),
                                    fingerprint_key=fingerprint_key,
                                    module_hit_scores=module_hit_scores,
                                    same_family=False,
                                )
                                key = _dedupe_key(plan)
                                if key not in seen:
                                    seen.add(key)
                                    heappush(queue, (-plan.weight, next(sequence), plan))

        output: list[CombinationPlan] = []
        while queue and len(output) < self.budget:
            _, _, plan = heappop(queue)
            output.append(plan)
        return output

    def _make_plan(
        self,
        *,
        signal: SignalPayload,
        additions: tuple[PlannedPayload, ...],
        fingerprint_key: str,
        module_hit_scores: dict[str, int],
        same_family: bool,
    ) -> CombinationPlan:
        families = [signal.family, *[item.payload.family for item in additions]]
        module_score_boost = sum(min(module_hit_scores.get(item.module, 0), 80) for item in additions) // 4
        pair_boost = sum(_family_pair_boost(fingerprint_key, signal.family, item.payload.family) for item in additions)
        relation_boost = 80 if same_family else 0
        if signal.family in {"path-normalization", "semicolon", "traversal"} and any(
            item.payload.family == "rewrite-header" for item in additions
        ):
            relation_boost += 90
        if signal.family in {"trust-header", "rewrite-header"} and any(
            item.payload.family == "path-normalization" for item in additions
        ):
            relation_boost += 80
        if signal.family == "method" and any(item.payload.family in {"trust-header", "rewrite-header"} for item in additions):
            relation_boost += 70

        addition_priority = sum(item.effective_priority for item in additions) // len(additions)
        weight = signal.score * 3 + signal.priority + addition_priority + relation_boost + pair_boost + module_score_boost
        priority_label = "HIGH" if weight >= 520 else "MEDIUM" if weight >= 390 else "LOW"
        reason = (
            f"{priority_label}: signal family {signal.family} + "
            f"{', '.join(families[1:])}; signal score {signal.score}; "
            f"fingerprint boost {pair_boost}; module hit boost {module_score_boost}"
        )
        return CombinationPlan(signal=signal, additions=additions, weight=weight, depth=1 + len(additions), reason=reason)


def _limited_signals(signals: list[SignalPayload]) -> list[SignalPayload]:
    by_module: dict[str, list[SignalPayload]] = {}
    for signal in sorted(signals, key=lambda item: (item.score, item.priority), reverse=True):
        bucket = by_module.setdefault(signal.module, [])
        if len(bucket) < SIGNAL_LIMITS.get(signal.module, 3):
            bucket.append(signal)
    selected = [item for bucket in by_module.values() for item in bucket]
    selected.sort(key=lambda item: (item.score, item.priority), reverse=True)
    return selected


def _candidates_by_family(plan: list[PlannedPayload]) -> dict[str, list[PlannedPayload]]:
    candidates: dict[str, list[PlannedPayload]] = {}
    for item in plan:
        candidates.setdefault(item.payload.family, []).append(item)
    for bucket in candidates.values():
        bucket.sort(key=lambda item: item.effective_priority, reverse=True)
        family = bucket[0].payload.family if bucket else ""
        del bucket[FAMILY_CAPS.get(family, 3) :]
    return candidates


def _top_family_candidates(candidates: dict[str, list[PlannedPayload]], family: str) -> list[PlannedPayload]:
    return candidates.get(family, [])[: FAMILY_CAPS.get(family, 3)]


def _family_pair_boost(fingerprint_key: str, left: str, right: str) -> int:
    boosts = FINGERPRINT_COMBO_BOOSTS.get(fingerprint_key, FINGERPRINT_COMBO_BOOSTS["unknown"])
    return boosts.get((left, right), boosts.get((right, left), 0))


def _fingerprint_key(fingerprint: str) -> str:
    lowered = fingerprint.lower()
    for key in FINGERPRINT_COMBO_BOOSTS:
        if key != "unknown" and key in lowered:
            return key
    return "unknown"


def _dedupe_key(plan: CombinationPlan) -> tuple[int, tuple[str, ...]]:
    return (
        plan.signal.case_index,
        tuple(sorted(f"{item.module}:{item.payload.value}" for item in plan.additions)),
    )
