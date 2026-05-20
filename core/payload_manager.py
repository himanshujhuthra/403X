"""Payload file validation, append, stats, and export helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from shutil import copy2

from config import EXPORT_DIR, PAYLOAD_DIR

PAYLOAD_FILES = (
    "headers.txt",
    "paths.txt",
    "methods.txt",
    "overrides.txt",
    "ports.txt",
    "protocols.txt",
    "extensions.txt",
    "traversal.txt",
    "cases.txt",
    "semicolon.txt",
    "encodes.txt",
    "queries.txt",
    "hosts.txt",
    "combos.txt",
)


CORE_SECTION = "CORE PAYLOADS"
CUSTOM_SECTION = "CUSTOM APPEND SECTION - HIMANSHU"
SECTION_LINES = {
    "===========================================================",
    CORE_SECTION,
    CUSTOM_SECTION,
    "Add your own payloads below",
    "Keep same format",
    "One payload per line",
}


@dataclass(slots=True)
class PayloadIssue:
    file: str
    line: int
    level: str
    message: str
    value: str = ""


@dataclass(slots=True)
class PayloadStats:
    files: int
    payloads: int
    comments: int
    duplicates: int
    issues: list[PayloadIssue] = field(default_factory=list)


def normalize_payload_files(payload_dir: Path = PAYLOAD_DIR) -> None:
    for filename in PAYLOAD_FILES:
        path = payload_dir / filename
        if not path.exists():
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        if CORE_SECTION not in lines:
            lines = ["===========================================================", CORE_SECTION, "===========================================================", *lines]
        if CUSTOM_SECTION not in lines:
            lines.extend(
                [
                    "",
                    "===========================================================",
                    CUSTOM_SECTION,
                    "===========================================================",
                    "# Add your own payloads below",
                    "# Keep same format",
                    "# One payload per line",
                ]
            )
        path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


def append_payload(target_file: str, payload: str, payload_dir: Path = PAYLOAD_DIR) -> tuple[bool, str]:
    filename = _normalize_filename(target_file)
    if filename not in PAYLOAD_FILES:
        return False, f"unknown payload file: {target_file}"
    clean = payload.strip()
    issue = validate_payload_line(clean, filename)
    if issue:
        return False, issue

    normalize_payload_files(payload_dir)
    path = payload_dir / filename
    lines = path.read_text(encoding="utf-8").splitlines()
    existing = {_payload_key(line) for line in lines if _is_payload_line(line)}
    if _payload_key(clean) in existing:
        return False, "duplicate payload ignored"

    try:
        marker_index = lines.index(CUSTOM_SECTION)
    except ValueError:
        marker_index = len(lines)
    insert_at = len(lines)
    if marker_index < len(lines) - 1:
        insert_at = len(lines)
    lines.insert(insert_at, clean)
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return True, f"appended to {filename}"


def validate_payloads(payload_dir: Path = PAYLOAD_DIR) -> PayloadStats:
    issues: list[PayloadIssue] = []
    seen: dict[tuple[str, str], int] = {}
    payload_count = 0
    comment_count = 0
    duplicate_count = 0

    for filename in PAYLOAD_FILES:
        path = payload_dir / filename
        if not path.exists():
            issues.append(PayloadIssue(filename, 0, "WARN", "payload file missing"))
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                comment_count += 1
                continue
            if _is_section_line(stripped):
                continue
            payload_count += 1
            syntax_issue = validate_payload_line(stripped, filename)
            if syntax_issue:
                issues.append(PayloadIssue(filename, number, "WARN", syntax_issue, stripped))
            key = (filename, _payload_key(stripped))
            if key in seen:
                duplicate_count += 1
                issues.append(PayloadIssue(filename, number, "WARN", f"duplicate of line {seen[key]}", stripped))
            else:
                seen[key] = number

    return PayloadStats(files=len(PAYLOAD_FILES), payloads=payload_count, comments=comment_count, duplicates=duplicate_count, issues=issues)


def export_payloads(destination: str | None = None, payload_dir: Path = PAYLOAD_DIR) -> Path:
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    output = Path(destination) if destination else EXPORT_DIR / "payloads"
    output.mkdir(parents=True, exist_ok=True)
    for filename in PAYLOAD_FILES:
        source = payload_dir / filename
        if source.exists():
            copy2(source, output / filename)
    return output


def validate_payload_line(line: str, filename: str) -> str | None:
    if not line or line.startswith("#") or _is_section_line(line):
        return None
    parts = [part.strip() for part in line.split("|")]
    value = parts[0]
    if not value:
        return "empty payload value"
    for part in parts[1:]:
        if "=" not in part:
            return f"bad metadata segment: {part}"
        key, val = part.split("=", 1)
        if not key.strip() or not val.strip():
            return f"bad metadata key/value: {part}"
    if filename in {"headers.txt", "overrides.txt", "hosts.txt", "protocols.txt"}:
        if ":" in value:
            key, header_value = value.split(":", 1)
            if not key.strip() or not header_value.strip():
                return "bad header syntax; expected 'Name: value'"
    if filename == "methods.txt" and not value.replace("-", "").isalpha():
        return "HTTP method should be alphabetic"
    return None


def _normalize_filename(value: str) -> str:
    name = Path(value.strip()).name
    return name if name.endswith(".txt") else f"{name}.txt"


def _payload_key(line: str) -> str:
    return line.split("|", 1)[0].strip().lower()


def _is_payload_line(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped and not stripped.startswith("#") and not _is_section_line(stripped))


def _is_section_line(line: str) -> bool:
    return line.strip() in SECTION_LINES
