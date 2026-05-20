"""Runtime defaults for SMART 403/401 ACCESS CONTROL BYPASS SCANNER."""

from __future__ import annotations

from pathlib import Path


APP_NAME = "403x"
AUTHOR = "HIMANSHU"
VERSION = "1.0.0-final"
LICENSE_NAME = "MIT License"
COPYRIGHT = "Copyright (c) HIMANSHU"

ROOT_DIR = Path(__file__).resolve().parent
PAYLOAD_DIR = ROOT_DIR / "payloads"
REPORT_DIR = ROOT_DIR / "reports"
EXPORT_DIR = ROOT_DIR / "exports"

DEFAULT_TIMEOUT = 10.0
DEFAULT_CONCURRENCY = 8
DEFAULT_RATE = 0.0
DEFAULT_DELAY = 0.0
DEFAULT_RETRIES = 2

ADMIN_KEYWORDS = (
    "admin",
    "dashboard",
    "control panel",
    "administrator",
    "root",
    "private",
    "forbidden bypass",
    "welcome",
    "logout",
)

INTERESTING_STATUS_CODES = {200, 201, 202, 204, 206, 301, 302, 307, 308}
BLOCKED_STATUS_CODES = {401, 403}
