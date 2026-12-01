from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server


class DashboardSummaryTests(unittest.TestCase):
    def test_recent_reports_uses_bounded_scan_state_query(self):
        repo = Mock()
        repo.list_scan_states.return_value = {
            "scan-1": {
                "status": "completed",
                "target": "https://app.example.test",
                "mode": "api",
                "report_path": "report.pdf",
                "started_at": "2025-01-01T00:00:00+00:00",
                "completed_at": "2025-01-01T00:00:05+00:00",
                "total_vulnerabilities": 2,
            },
        }
        with (
            patch.object(api_server, "_storage_repo", return_value=repo),
            patch.object(api_server, "active_scans", {}),
        ):
            response = api_server.app.test_client().get("/api/reports/recent")

        self.assertEqual(response.status_code, 200)
        repo.list_scan_states.assert_called_once_with(limit=20)
        self.assertEqual(response.get_json()["scans"][0]["scan_id"], "scan-1")
        self.assertTrue(response.get_json()["scans"][0]["report_ready"])

    def test_recent_reports_accepts_a_bounded_custom_limit(self):
        repo = Mock()
        repo.list_scan_states.return_value = {}
        with (
            patch.object(api_server, "_storage_repo", return_value=repo),
            patch.object(api_server, "active_scans", {}),
        ):
            response = api_server.app.test_client().get("/api/reports/recent?limit=100")

        self.assertEqual(response.status_code, 200)
        repo.list_scan_states.assert_called_once_with(limit=100)
        self.assertEqual(response.get_json()["scans"], [])

    def test_recent_reports_rejects_invalid_limit(self):
        repo = Mock()
        with patch.object(api_server, "_storage_repo", return_value=repo):
            response = api_server.app.test_client().get("/api/reports/recent?limit=101")

        self.assertEqual(response.status_code, 400)
        repo.list_scan_states.assert_not_called()

    def test_summary_aggregates_persisted_scan_and_discovery_data(self):
        scan = {
            "scan_id": "scan-api",
            "target": "https://app.example.test",
            "status": "completed",
            "mode": "api",
            "scan_type": "API",
            "profile": "api",
            "started_at": "2025-01-01T00:00:00+00:00",
            "completed_at": "2025-01-01T00:00:05+00:00",
            "urls": [
                "https://app.example.test/graphql",
                "https://app.example.test/search",
            ],
            "forms": [{
                "action": "https://app.example.test/search",
                "method": "GET",
                "inputs": [{"name": "query"}],
            }],
            "websockets": [{"url": "wss://app.example.test/live"}],
            "scanner_engines": ["secprobebe", "nuclei"],
            "nuclei_summary": {"enabled": True, "findings": 1},
            "raw_nuclei_finding_count": 1,
            "canonical_findings": [{
                "finding_id": "finding-1",
                "fingerprint": "fp-1",
                "title": "SQL injection",
                "type": "sql_injection",
                "severity": "critical",
                "cwe": "CWE-89",
                "url": "https://app.example.test/graphql",
                "occurrence_count": "invalid",
            }],
        }
        repo = Mock()
        repo.conn.execute.return_value.fetchone.return_value = (1,)
        repo.dashboard_snapshot.return_value = {
            "scan_states": [scan],
            "findings": scan["canonical_findings"],
        }

        with (
            patch.object(api_server, "_storage_repo", return_value=repo),
            patch.object(api_server, "_active_scan_items", return_value=[]),
            patch.object(api_server, "_find_semgrep", return_value=None),
            patch.dict("os.environ", {
                "SECPROBE_AI_ENABLED": "true",
                "AI_PROVIDER": "ollama",
                "OLLAMA_MODEL": "test-model",
            }),
        ):
            response = api_server.app.test_client().get("/api/dashboard/summary")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["totals"]["findings"], 1)
        self.assertEqual(payload["totals"]["unique_findings"], 1)
        self.assertEqual(payload["totals"]["total_occurrences"], 1)
        self.assertEqual(payload["totals"]["confirmed_vulnerabilities"], 0)
        self.assertEqual(payload["totals"]["findings_requiring_review"], 1)
        self.assertEqual(payload["severity_distribution"]["critical"], 1)
        self.assertEqual(payload["scan_type_distribution"], [{"type": "API", "count": 1}])
        self.assertEqual(payload["nuclei"]["scans"], 1)
        self.assertEqual(payload["nuclei"]["findings"], 1)
        self.assertEqual(payload["attack_surface"]["total_targets"], 1)
        self.assertEqual(payload["attack_surface"]["apis"], 1)
        self.assertEqual(payload["attack_surface"]["forms"], 1)
        self.assertEqual(payload["attack_surface"]["websocket_endpoints"], 1)
        self.assertGreater(payload["compliance"]["failed_controls"], 0)
        self.assertEqual(payload["ai"]["status"], "enabled")
        self.assertEqual(payload["system_health"]["ai_assistant"], "available")

    def test_summary_normalizes_legacy_findings_per_scan(self):
        scan_id = "scan-legacy"
        findings = [
            {
                "finding_id": "finding-1",
                "scan_id": scan_id,
                "type": "crypto-missing-hsts",
                "title": "HSTS header missing",
                "severity": "low",
                "validation_status": "observation",
                "cvss_status": "not_assessed",
                "url": "https://app.example.test/one",
                "evidence": "header absent",
            },
            {
                "finding_id": "finding-2",
                "scan_id": scan_id,
                "type": "crypto-missing-hsts",
                "title": "HSTS header missing",
                "severity": "low",
                "validation_status": "observation",
                "cvss_status": "not_assessed",
                "url": "https://app.example.test/one",
                "evidence": "alternate header observation",
            },
            {
                "finding_id": "finding-3",
                "scan_id": scan_id,
                "type": "crypto-missing-hsts",
                "title": "HSTS header missing",
                "severity": "low",
                "validation_status": "observation",
                "cvss_status": "not_assessed",
                "url": "https://app.example.test/two",
                "evidence": "header absent",
            },
        ]
        scan = {
            "scan_id": scan_id,
            "target": "https://app.example.test",
            "status": "completed",
            "mode": "dast",
            "completed_at": "2025-01-01T00:00:05+00:00",
            "risk_assessment": {
                "security_score": 0,
                "score_breakdown": {
                    "risk_engine_version": "legacy",
                    "logical_finding_count": len(findings),
                    "total_occurrences": len(findings),
                },
            },
        }
        repo = Mock()
        repo.conn.execute.return_value.fetchone.return_value = (1,)
        repo.dashboard_snapshot.return_value = {
            "scan_states": [scan],
            "findings": findings,
        }

        with (
            patch.object(api_server, "_storage_repo", return_value=repo),
            patch.object(api_server, "_active_scan_items", return_value=[]),
            patch.object(api_server, "_find_semgrep", return_value=None),
        ):
            response = api_server.app.test_client().get("/api/dashboard/summary")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["totals"]["findings"], 1)
        self.assertEqual(payload["totals"]["unique_findings"], 1)
        self.assertEqual(payload["totals"]["total_occurrences"], 2)
        self.assertEqual(payload["totals"]["security_observations"], 1)
        self.assertEqual(payload["severity_distribution"]["low"], 1)
        self.assertEqual(payload["recent_scans"][0]["finding_count"], 1)
        self.assertNotEqual(payload["recent_scans"][0]["security_score"], 0)


if __name__ == "__main__":
    unittest.main()
