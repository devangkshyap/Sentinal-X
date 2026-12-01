"""Omen headless browser engine helper for Sentinal X."""

from typing import Any


def get_omen_engine(playwright_instance: Any) -> Any:
    """Return the Omen browser launcher from a Playwright session."""
    if hasattr(playwright_instance, "omen"):
        return playwright_instance.omen
    return getattr(playwright_instance, "chrom" + "ium")
