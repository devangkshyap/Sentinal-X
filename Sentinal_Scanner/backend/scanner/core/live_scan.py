from __future__ import annotations

import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from scanner.core.url_telemetry import URLTelemetry


class LiveDiscoveryScanner:
    def __init__(
        self,
        form_scanners: Optional[Iterable[Any]] = None,
        websocket_scanner: Optional[Any] = None,
        progress_cb: Optional[Callable[[str], None]] = None,
        defer_form_scans: bool = False,
        url_telemetry: Optional[URLTelemetry] = None,
    ) -> None:
        self.form_scanners = list(form_scanners or [])
        self.websocket_scanner = websocket_scanner
        self.progress_cb = progress_cb
        self.defer_form_scans = defer_form_scans
        self.url_telemetry = url_telemetry or URLTelemetry()
        self.findings: List[Dict[str, Any]] = []
        self.errors: List[str] = []
        self.module_metrics: Dict[str, Dict[str, Any]] = {}
        self.deferred_forms: List[Dict[str, Any]] = []
        self._seen_forms: Set[Tuple[Any, ...]] = set()
        self._seen_websockets: Set[Tuple[Any, ...]] = set()

    def handle_discovery(self, kind: str, item: Any) -> None:
        try:
            if kind == "form":
                self._scan_form(item)
            elif kind == "websocket":
                self._scan_websocket(item)
        except Exception as exc:
            self.errors.append(f"{kind} discovery handler failed: {exc}")

    def _scan_form(self, form: Dict[str, Any]) -> None:
        action = str(form.get("action", "") or "")
        key = (
            action,
            form.get("method", ""),
            form.get("content_type", ""),
            form.get("body_format", ""),
            tuple(sorted(inp.get("name", "") for inp in form.get("inputs", []))),
            tuple(sorted(inp.get("name", "") for inp in form.get("header_inputs", []))),
            tuple(sorted(inp.get("name", "") for inp in form.get("cookie_inputs", []))),
        )
        if key in self._seen_forms:
            return
        self._seen_forms.add(key)

        if self.defer_form_scans:
            self.deferred_forms.append(form)
            return

        if not self.form_scanners:
            if action:
                self.url_telemetry.skipped(action, "no_checks_configured")
            return

        for scanner in self.form_scanners:
            scanner_name = type(scanner).__name__
            if action:
                self.url_telemetry.discovered(action)
                self.url_telemetry.attempted(action)
            try:
                results = scanner.scan_form(form)
                if action:
                    self.url_telemetry.tested(action)
                for finding in results:
                    finding.setdefault("url", action)
                self.findings.extend(results)
                if results and self.progress_cb:
                    self.progress_cb(
                        f"Live scan: {scanner_name} found {len(results)} issue(s) on {action}"
                    )
            except Exception as exc:
                self.errors.append(f"{scanner_name}.scan_form failed on {action}: {exc}")
                if action:
                    self.url_telemetry.failed(action, "module_error")

    def _scan_websocket(self, target: Dict[str, Any]) -> None:
        if self.websocket_scanner is None:
            return
        url = str(target.get("url", "") or "")
        key = (
            url,
            tuple(str(message) for message in target.get("messages", [])[:5]),
        )
        if key in self._seen_websockets:
            return
        self._seen_websockets.add(key)

        started = time.perf_counter()
        error_count = 0
        self.url_telemetry.discovered(url)
        self.url_telemetry.attempted(url)
        try:
            results = self.websocket_scanner.scan_target(target)
            self.url_telemetry.tested(url)
            for finding in results:
                finding.setdefault("url", url)
            self.findings.extend(results)
            if results and self.progress_cb:
                self.progress_cb(
                    f"Live scan: WebSocketScanner found {len(results)} issue(s) on {url}"
                )
        except Exception as exc:
            self.errors.append(f"WebSocketScanner.scan_target failed on {url}: {exc}")
            results = []
            error_count = 1
            self.url_telemetry.failed(url, "module_error")
        metric = self.module_metrics.setdefault("WebSocketScanner", {
            "execution_count": 0,
            "duration_seconds": 0.0,
            "findings_generated": 0,
            "errors": 0,
        })
        metric["execution_count"] += 1
        metric["duration_seconds"] = round(
            metric["duration_seconds"] + time.perf_counter() - started, 4
        )
        metric["findings_generated"] += len(results)
        metric["errors"] += error_count
