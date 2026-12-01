from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from scanner.core.live_scan import LiveDiscoveryScanner


class FakeFormScanner:
    def __init__(self):
        self.calls = 0

    def scan_form(self, form):
        self.calls += 1
        return []


class LiveScanDeferredFormsTests(unittest.TestCase):
    def test_deferred_forms_are_deduplicated_without_blocking_discovery(self):
        scanner = FakeFormScanner()
        live_scanner = LiveDiscoveryScanner(
            form_scanners=[scanner],
            defer_form_scans=True,
        )
        form = {
            "action": "https://example.test/search",
            "method": "get",
            "inputs": [{"name": "q"}],
        }

        live_scanner.handle_discovery("form", form)
        live_scanner.handle_discovery("form", dict(form))

        self.assertEqual(scanner.calls, 0)
        self.assertEqual(live_scanner.deferred_forms, [form])

    def test_form_scanning_remains_immediate_by_default(self):
        scanner = FakeFormScanner()
        live_scanner = LiveDiscoveryScanner(form_scanners=[scanner])

        live_scanner.handle_discovery(
            "form",
            {"action": "https://example.test/search", "inputs": []},
        )

        self.assertEqual(scanner.calls, 1)


class ScanTimeoutTests(unittest.TestCase):
    def test_default_scan_timeout_allows_forty_five_minutes(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(api_server._scan_timeout_seconds(), 2700)

    def test_scan_timeout_can_be_configured(self):
        with patch.dict(
            "os.environ",
            {"SECPROBE_SCAN_TIMEOUT_SECONDS": "2400"},
            clear=True,
        ):
            self.assertEqual(api_server._scan_timeout_seconds(), 2400)

    def test_legacy_scan_timeout_setting_remains_supported(self):
        with patch.dict(
            "os.environ",
            {"secprobe_SCAN_TIMEOUT_SECONDS": "2100"},
            clear=True,
        ):
            self.assertEqual(api_server._scan_timeout_seconds(), 2100)


if __name__ == "__main__":
    unittest.main()
