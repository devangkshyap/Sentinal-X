"""Safe, stable user-facing report filename construction."""
from __future__ import annotations

import re
from urllib.parse import urlsplit


_ALLOWED_EXTENSIONS = {"pdf", "json", "sarif", "xml"}


def report_filename(scan_id: str, target: str, extension: str) -> str:
    """Build the shared report name from a target hostname and stable scan ID."""
    parsed = urlsplit(str(target or "").strip())
    try:
        hostname = parsed.hostname or ""
    except ValueError:
        hostname = ""
    hostname = hostname.rstrip(".").lower()
    website = re.sub(r"[^a-z0-9-]+", "-", hostname.replace(".", "-"))
    website = re.sub(r"-+", "-", website).strip("-") or "target"
    safe_scan_id = re.sub(r"[^A-Za-z0-9_-]+", "-", str(scan_id or "")).strip("-")
    if not safe_scan_id:
        safe_scan_id = "scan"
    normalized_extension = str(extension or "").lower().lstrip(".")
    if normalized_extension not in _ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported report extension: {extension}")
    return f"Sentinal_X_{website}_{normalized_extension.upper()}_{safe_scan_id}.{normalized_extension}"
