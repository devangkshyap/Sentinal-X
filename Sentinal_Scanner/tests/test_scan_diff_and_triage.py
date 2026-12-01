import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

import api_server  # noqa: E402
from scanner.storage.repository import StorageRepository  # noqa: E402


class ScanDiffAndTriageTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "test_sentinal.db"
        self.repo = StorageRepository(str(self.db_path))
        self.orig_get_repo = api_server._storage_repo
        self.orig_reports_dir = api_server.REPORTS_DIR
        api_server.REPORTS_DIR = str(Path(self._tmp.name) / "reports")
        Path(api_server.REPORTS_DIR).mkdir(parents=True, exist_ok=True)
        api_server._storage_repo = lambda: self.repo
        self.client = api_server.app.test_client()

    def tearDown(self):
        api_server._storage_repo = self.orig_get_repo
        api_server.REPORTS_DIR = self.orig_reports_dir
        try:
            self.repo.close()
        except Exception:
            pass
        self._tmp.cleanup()

    def test_scan_diff_classifies_new_resolved_and_persistent_findings(self):
        self.repo.save_scan_state(
            "scan-base",
            {
                "scan_id": "scan-base",
                "target": "https://example.test/",
                "status": "completed",
                "started_at": "2026-11-29T10:00:00+00:00",
                "findings": [
                    {
                        "finding_id": "f-persist",
                        "type": "header-missing",
                        "title": "Missing X-Content-Type-Options",
                        "url": "https://example.test/",
                        "param": "X-Content-Type-Options",
                        "cwe": "CWE-693",
                        "severity": "low",
                    },
                    {
                        "finding_id": "f-resolved",
                        "type": "header-missing",
                        "title": "Missing X-Frame-Options",
                        "url": "https://example.test/",
                        "param": "X-Frame-Options",
                        "cwe": "CWE-693",
                        "severity": "low",
                    },
                ],
            },
        )
        self.repo.save_scan_state(
            "scan-curr",
            {
                "scan_id": "scan-curr",
                "target": "https://example.test/",
                "status": "completed",
                "started_at": "2026-11-30T10:00:00+00:00",
                "findings": [
                    {
                        "finding_id": "f-persist-2",
                        "type": "header-missing",
                        "title": "Missing X-Content-Type-Options",
                        "url": "https://example.test/",
                        "param": "X-Content-Type-Options",
                        "cwe": "CWE-693",
                        "severity": "low",
                    },
                    {
                        "finding_id": "f-new",
                        "type": "crypto-missing-hsts",
                        "title": "Crypto Missing Hsts",
                        "url": "https://example.test/",
                        "param": "Strict-Transport-Security",
                        "cwe": "CWE-319",
                        "severity": "low",
                    },
                ],
            },
        )

        res = self.client.get("/api/scan/scan-curr/diff?baseline_scan_id=scan-base")
        self.assertEqual(res.status_code, 200)
        body = res.get_json()
        self.assertEqual(body["summary"], {"new_count": 1, "resolved_count": 1, "persistent_count": 1})
        self.assertEqual(body["new_findings"][0]["title"], "Crypto Missing Hsts")
        self.assertEqual(body["resolved_findings"][0]["title"], "Missing X-Frame-Options")
        self.assertEqual(body["persistent_findings"][0]["title"], "Missing X-Content-Type-Options")

    def test_executive_pdf_download_profile(self):
        self.repo.save_scan_state(
            "scan-exec",
            {
                "scan_id": "scan-exec",
                "target": "https://example.test/",
                "status": "completed",
                "started_at": "2026-11-30T10:00:00+00:00",
                "findings": [
                    {
                        "finding_id": "f-1",
                        "type": "crypto-missing-hsts",
                        "title": "Crypto Missing Hsts",
                        "url": "https://example.test/",
                        "severity": "low",
                        "evidence": "HSTS header absent.",
                    }
                ],
            },
        )
        res = self.client.get("/api/download/scan-exec?profile=executive")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.data.startswith(b"%PDF"))
        self.assertIn("EXECUTIVE", res.headers.get("Content-Disposition", "").upper())


if __name__ == "__main__":
    unittest.main()
