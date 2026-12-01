from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.modules.crypto_scanner import CryptoScanner
from scanner.utils.deduplication import normalize_and_deduplicate_findings


class MixedContentDetectionTests(unittest.TestCase):
    page_url = "https://example.test/page"

    def detect(self, markup: str, *, response_url: str | None = None):
        response = SimpleNamespace(
            headers={"Content-Type": "text/html; charset=utf-8"},
            text=markup,
            url=response_url or self.page_url,
        )
        return CryptoScanner()._check_mixed_content(
            self.page_url,
            response,
            urlparse(self.page_url),
        )

    def test_navigation_only_http_anchor_is_not_mixed_content(self):
        self.assertEqual(
            self.detect('<a href="http://outside.test/page">continue</a>'),
            [],
        )

    def test_http_script_is_only_a_potential_finding_without_browser_evidence(self):
        finding = self.detect('<script src="http://cdn.test/app.js"></script>')[0]
        self.assertEqual(finding["type"], "crypto-potential-mixed-content")
        self.assertEqual(finding["finding_status"], "potential")
        self.assertEqual(finding["detection_classification"], "potential")
        self.assertEqual(finding["resource_type"], "script")
        self.assertEqual(finding["browser_request_status"], "not_observed")
        self.assertIsNone(finding["final_request_url"])
        self.assertEqual(finding["severity"], "informational")

    def test_http_stylesheet_is_classified_as_active(self):
        finding = self.detect(
            '<link rel="stylesheet" href="http://cdn.test/site.css">'
        )[0]
        self.assertEqual(finding["resource_type"], "stylesheet")
        self.assertEqual(finding["metadata"]["rule_id"], "SECURITY-MIXED-CONTENT-ACTIVE")

    def test_http_images_and_media_are_classified_as_passive(self):
        findings = self.detect(
            '<img src="http://cdn.test/a.png">'
            '<video poster="http://cdn.test/poster.png">'
            '<audio src="http://cdn.test/audio.mp3"></audio>'
        )
        self.assertEqual(
            {finding["resource_type"] for finding in findings},
            {"image", "audio"},
        )
        self.assertTrue(all(finding["finding_status"] == "potential" for finding in findings))

    def test_https_resources_are_not_reported(self):
        self.assertEqual(
            self.detect('<script src="https://cdn.test/app.js"></script>'),
            [],
        )

    def test_response_redirect_uses_final_page_as_source_evidence(self):
        finding = self.detect(
            '<script src="http://cdn.test/app.js"></script>',
            response_url="https://example.test/final",
        )[0]
        self.assertEqual(finding["source_page_url"], "https://example.test/final")
        self.assertEqual(finding["original_request_url"], "http://cdn.test/app.js")
        self.assertIsNone(finding["final_request_url"])

    def test_upgraded_or_blocked_resources_are_never_claimed_as_loaded(self):
        for markup in (
            '<img src="http://cdn.test/image.png">',
            '<script src="http://cdn.test/app.js"></script>',
        ):
            with self.subTest(markup=markup):
                finding = self.detect(markup)[0]
                self.assertEqual(finding["finding_status"], "potential")
                self.assertEqual(finding["browser_request_status"], "not_observed")
                self.assertNotIn("loaded successfully", finding["evidence"])

    def test_empty_or_non_html_evidence_does_not_create_a_finding(self):
        response = SimpleNamespace(headers={"Content-Type": "application/json"}, text="{}")
        self.assertEqual(
            CryptoScanner()._check_mixed_content(
                self.page_url, response, urlparse(self.page_url)
            ),
            [],
        )

    def test_duplicate_resource_occurrences_are_preserved_after_deduplication(self):
        findings = self.detect(
            '<script src="http://cdn.test/app.js"></script>'
            '<script src="http://cdn.test/app.js"></script>'
        )
        normalized = normalize_and_deduplicate_findings(
            findings,
            target_url=self.page_url,
        )
        self.assertEqual(len(normalized), 1)
        self.assertEqual(normalized[0]["occurrence_count"], 2)
        self.assertEqual(len(normalized[0]["occurrences"]), 2)


if __name__ == "__main__":
    unittest.main()
