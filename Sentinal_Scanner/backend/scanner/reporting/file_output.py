"""Atomic report file output helpers."""
from __future__ import annotations

import os
import tempfile


def atomic_write_bytes(path: str, content: bytes) -> None:
    """Replace a report only after the complete content has been written."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    temporary_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=directory,
            prefix=".secprobe-report-",
            suffix=".tmp",
            delete=False,
        ) as output:
            temporary_path = output.name
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_path, path)
    except Exception:
        if temporary_path and os.path.exists(temporary_path):
            os.unlink(temporary_path)
        raise


def atomic_write_text(path: str, content: str) -> None:
    """Write UTF-8 report text atomically."""
    atomic_write_bytes(path, content.encode("utf-8"))
