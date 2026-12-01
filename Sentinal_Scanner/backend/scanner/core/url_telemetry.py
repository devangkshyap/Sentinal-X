from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Dict, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)


SKIP_REASONS = {
    "depth_limit",
    "page_limit",
    "target_limit",
    "api_request_limit",
    "no_test_input",
    "safe_mode_forms_disabled",
    "scan_cancelled",
    "unsupported_resource",
    "out_of_scope",
    "crawler_exclusion",
    "logout_link",
    "discovery_only",
    "no_checks_configured",
}

FAILURE_REASONS = {
    "navigation_error",
    "http_error",
    "module_error",
    "scan_cancelled",
    "policy_error",
    "request_error",
    "other",
}

URL_TELEMETRY_DEFINITIONS = {
    "discovered_url_count": (
        "Distinct normalized HTTP(S) endpoint URLs (query values excluded) found by the crawler, browser network "
        "capture, API specification discovery, or scan inputs."
    ),
    "eligible_url_count": (
        "Distinct discovered URLs eligible for at least one applicable configured check "
        "after scope, safety, and module applicability filters."
    ),
    "attempted_url_count": (
        "Distinct URLs where the scanner started a navigation, observed an API "
        "request, or dispatched a scanner check."
    ),
    "navigated_url_count": (
        "Distinct URLs whose crawler navigation or HTTP discovery probe received "
        "a final response; HTTP error responses still count as navigated."
    ),
    "successfully_tested_url_count": (
        "Distinct URLs where at least one applicable security scanner completed "
        "without an execution error; navigation alone is not a test."
    ),
    "skipped_url_count": (
        "Distinct URLs with at least one test path omitted by a recorded policy, "
        "limit, or applicability condition; may overlap other outcomes."
    ),
    "failed_url_count": (
        "Distinct URLs with at least one failed navigation or scanner execution; "
        "a partially successful URL may also be successfully tested."
    ),
    "check_outcomes": (
        "Per-endpoint, per-scanner attempt, completion, and failure counts; query "
        "values are excluded from endpoint identities."
    ),
}


def _url_identity(url: str) -> str:
    value = str(url or "").strip()
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").rstrip(".").lower()
        scheme = {"ws": "http", "wss": "https"}.get(scheme, scheme)
        if scheme not in {"http", "https"} or not hostname:
            return value
        port = parsed.port
        default_port = 443 if scheme == "https" else 80
        netloc = f"[{hostname}]" if ":" in hostname else hostname
        if port and port != default_port:
            netloc = f"{netloc}:{port}"
        fragment = parsed.fragment if parsed.fragment.startswith("/") else ""
        return urlunsplit((scheme, netloc, parsed.path or "/", "", fragment))
    except (TypeError, ValueError):
        return value


class URLTelemetry:
    """Thread-safe, unique-URL outcome counters with non-sensitive reason codes."""

    def __init__(
        self,
        on_change: Optional[Callable[[Dict[str, Any]], None]] = None,
        notify_interval_seconds: float = 1.0,
    ) -> None:
        self._lock = threading.RLock()
        self._on_change = on_change
        self._notify_interval_seconds = max(0.0, notify_interval_seconds)
        self._last_notification = 0.0
        self._discovered: Set[str] = set()
        self._eligible: Set[str] = set()
        self._attempted: Set[str] = set()
        self._navigated: Set[str] = set()
        self._tested: Set[str] = set()
        self._skipped: Set[str] = set()
        self._failed: Set[str] = set()
        self._skip_reasons: Dict[str, Set[str]] = {}
        self._failure_reasons: Dict[str, Set[str]] = {}
        self._check_outcomes: Dict[str, Dict[str, Dict[str, Any]]] = {}

    def discovered(self, url: str) -> None:
        self._record("_discovered", url)

    def eligible(self, url: str) -> None:
        self._record("_eligible", url)

    def attempted(self, url: str) -> None:
        self._record("_attempted", url)

    def navigated(self, url: str) -> None:
        self._record("_navigated", url)

    def tested(self, url: str) -> None:
        self._record("_tested", url)

    def check_started(self, url: str, check_name: str) -> None:
        self._record_check(url, check_name, "attempted")

    def check_completed(self, url: str, check_name: str) -> None:
        self._record_check(url, check_name, "completed")

    def check_failed(self, url: str, check_name: str, reason: str) -> None:
        self._record_check(url, check_name, "failed", reason)

    def skipped(self, url: str, reason: str) -> None:
        self._record_outcome("_skipped", "_skip_reasons", url, reason, SKIP_REASONS)

    def failed(self, url: str, reason: str) -> None:
        self._record_outcome("_failed", "_failure_reasons", url, reason, FAILURE_REASONS)

    def has_outcome(self, url: str) -> bool:
        key = _url_identity(url)
        with self._lock:
            return key in self._tested or key in self._skipped or key in self._failed

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            discovered = len(self._discovered)
            eligible = len(self._eligible)
            attempted = len(self._attempted)
            navigated = len(self._navigated)
            tested = len(self._tested)
            skipped = len(self._skipped)
            failed = len(self._failed)
            return {
                "discovered_url_count": discovered,
                "eligible_url_count": eligible,
                "attempted_url_count": attempted,
                "navigated_url_count": navigated,
                "successfully_tested_url_count": tested,
                "skipped_url_count": skipped,
                "failed_url_count": failed,
                "partial_failure_url_count": len(self._tested & self._failed),
                "discovery_coverage_percent": (
                    round(discovered / discovered * 100.0, 1) if discovered else 0.0
                ),
                "eligible_testing_coverage_percent": (
                    round(tested / eligible * 100.0, 1) if eligible else 0.0
                ),
                "skip_reasons": self._reason_counts(self._skip_reasons),
                "failure_reasons": self._reason_counts(self._failure_reasons),
                "check_outcomes": {
                    endpoint: {
                        check: {
                            **{
                                key: value
                                for key, value in outcome.items()
                                if key != "failure_reasons"
                            },
                            "failure_reasons": dict(
                                sorted(outcome["failure_reasons"].items())
                            ),
                        }
                        for check, outcome in sorted(checks.items())
                    }
                    for endpoint, checks in sorted(self._check_outcomes.items())
                },
                "definitions": dict(URL_TELEMETRY_DEFINITIONS),
            }

    def _record_check(
        self,
        url: str,
        check_name: str,
        outcome_name: str,
        reason: str = "",
    ) -> None:
        endpoint = _url_identity(url)
        check = str(check_name or "").strip()[:100] or "unknown"
        if not endpoint:
            return
        with self._lock:
            outcomes = self._check_outcomes.setdefault(endpoint, {}).setdefault(
                check,
                {
                    "attempted": 0,
                    "completed": 0,
                    "failed": 0,
                    "failure_reasons": {},
                },
            )
            outcomes[outcome_name] += 1
            if outcome_name == "failed":
                safe_reason = reason if reason in FAILURE_REASONS else "other"
                reasons = outcomes["failure_reasons"]
                reasons[safe_reason] = reasons.get(safe_reason, 0) + 1
        self._notify()

    def _record(self, collection_name: str, url: str) -> None:
        key = _url_identity(url)
        if not key:
            return
        with self._lock:
            collection = getattr(self, collection_name)
            if key in collection:
                return
            collection.add(key)
        self._notify()

    def _record_outcome(
        self,
        collection_name: str,
        reasons_name: str,
        url: str,
        reason: str,
        allowed_reasons: Set[str],
    ) -> None:
        key = _url_identity(url)
        if not key:
            return
        safe_reason = reason if reason in allowed_reasons else "other"
        with self._lock:
            collection = getattr(self, collection_name)
            is_new = key not in collection
            collection.add(key)
            reasons = getattr(self, reasons_name)
            url_reasons = reasons.setdefault(key, set())
            reason_is_new = safe_reason not in url_reasons
            url_reasons.add(safe_reason)
        if is_new or reason_is_new:
            self._notify()

    @staticmethod
    def _reason_counts(reasons: Dict[str, Set[str]]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for values in reasons.values():
            for reason in values:
                counts[reason] = counts.get(reason, 0) + 1
        return dict(sorted(counts.items()))

    def _notify(self) -> None:
        if self._on_change is None:
            return
        with self._lock:
            now = time.monotonic()
            if now - self._last_notification < self._notify_interval_seconds:
                return
            self._last_notification = now
            callback = self._on_change
            payload = self.snapshot()
        try:
            callback(payload)
        except Exception as exc:
            logger.warning(
                "URL telemetry publication failed (%s).",
                type(exc).__name__,
            )
            return
