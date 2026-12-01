"""Compatibility-aware environment settings for SecProbe A."""
from __future__ import annotations

import os
from typing import Any


def get_product_env(name: str, default: Any = None) -> Any:
    """Read a SecProbe setting, falling back to its legacy secprobe name."""
    if not name.startswith("SECPROBE_"):
        raise ValueError("Product environment names must start with SECPROBE_.")

    suffix = name[len("SECPROBE_"):]
    legacy_prefixes = ("secprobe_", "secprobebe_", "secprobebebe_")

    value = os.environ.get(name)
    if value:
        return value

    for prefix in legacy_prefixes:
        legacy_name = f"{prefix}{suffix}"
        legacy_val = os.environ.get(legacy_name)
        if legacy_val:
            return legacy_val

    return default
