"""Scoring model for access-control bypass signals."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class Score:
    value: int
    level: str


def score_diff(
    *,
    status_changed: bool,
    length_changed: bool,
    hash_changed: bool,
    title_changed: bool,
    keyword_detected: bool,
    redirect_changed: bool,
) -> Score:
    value = 0
    value += 20 if status_changed else 0
    value += 30 if length_changed else 0
    value += 40 if hash_changed else 0
    value += 25 if title_changed else 0
    value += 50 if keyword_detected else 0
    value += 20 if redirect_changed else 0

    if value >= 90:
        level = "HIGH"
    elif value >= 50:
        level = "MEDIUM"
    else:
        level = "LOW"
    return Score(value=value, level=level)
