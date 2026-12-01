from __future__ import annotations

import copy
import sys
import threading
import tempfile
import time
import unittest
from io import BytesIO
from importlib import import_module
from pathlib import Path
from unittest.mock import patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from api_server import app
from scanner.core.models import ScanConfig
from scanner.reporting.json_export import build_scan_json
from scanner.security.attack_path_engine import AttackPathEngine

pdf_generator = import_module("scanner.reporting.pdf_generator")


class AttackPathEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = AttackPathEngine()
        self.finding = {
            "finding_id": "finding-1",
            "type": "sqli",
            "severity": "High",
            "cvss_score": 8.1,
            "confidence": 92,
            "normalized_endpoint": "https://api.local/users",
            "method": "POST",
            "parameter_name": "id",
            "cwe": "CWE-89",
            "owasp": "A03:2021 Injection",
            "discovery_evidence": "Database error disclosed customer data.",
            "proof_status": "succeeded",
            "risk_score": 73,
            "risk_level": "HIGH",
            "priority": "P1",
            "occurrence_count": 2,
            "source_engine": "secprobe",
        }

    def test_no_findings_or_unsupported_evidence_returns_no_path(self):
        self.assertEqual(self.engine.analyze([]), [])
        unrelated = {**self.finding, "discovery_evidence": "A server returned a status code."}
        self.assertEqual(self.engine.analyze([unrelated]), [])

    def test_matching_evidence_builds_confirmed_path_without_mutating_finding(self):
        original = copy.deepcopy(self.finding)
        result = self.engine.analyze([self.finding], {
            "top_risks": [{
                "finding_id": "finding-1",
                "risk_score": 73,
                "risk_level": "HIGH",
                "priority": "P1",
            }]
        })
        self.assertEqual(len(result), 1)
        path = result[0]
        self.assertEqual(path["status"], "CONFIRMED")
        self.assertEqual(path["risk_score"], 73)
        self.assertEqual(path["finding_ids"], ["finding-1"])
        self.assertEqual(path["entry_point"]["parameter"], "id")
        self.assertEqual(self.finding, original)

    def test_evidence_controls_potential_and_speculative_status(self):
        potential = {**self.finding, "proof_status": "partial"}
        potential["discovery_evidence"] = "SQL syntax error showed the database response."
        speculative = {**potential, "discovery_evidence": "Potentially a database error could disclose data."}
        self.assertEqual(self.engine.analyze([potential])[0]["status"], "POTENTIAL")
        self.assertEqual(self.engine.analyze([speculative])[0]["status"], "SPECULATIVE")

    def test_incomplete_evidence_cannot_confirm_the_entire_chain(self):
        partial_chain = {
            **self.finding,
            "discovery_evidence": "Database error was returned by the application.",
        }
        self.assertEqual(self.engine.analyze([partial_chain])[0]["status"], "POTENTIAL")

    def test_json_report_includes_paths(self):
        config = ScanConfig(scan_id="scan-1", target_base_url="https://api.local")
        payload = build_scan_json(
            scan_config=config,
            legacy_findings=[self.finding],
            attack_paths=self.engine.analyze([self.finding]),
        )
        self.assertEqual(payload["attack_paths"][0]["finding_ids"], ["finding-1"])

    def test_pdf_report_renders_attack_path_evidence_and_empty_state(self):
        captured = []
        original_paragraph = pdf_generator.Paragraph

        def capture_paragraph(text, *args, **kwargs):
            if isinstance(text, str):
                captured.append(text)
            return original_paragraph(text, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "attack-path.pdf"
            with patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph):
                pdf_generator.generate_pdf_report(
                    "https://api.local",
                    ["https://api.local"],
                    [],
                    [self.finding],
                    str(path),
                    attack_paths=self.engine.analyze([self.finding]),
                )
            self.assertTrue(path.is_file())
        self.assertTrue(any("Attack Path Analysis" in item or "Attack-path analysis" in item or "Potential Attack Scenarios" in item for item in captured))
        self.assertTrue(any("SQL injection impact path" in item for item in captured))

        captured.clear()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty-paths.pdf"
            with patch.object(pdf_generator, "Paragraph", side_effect=capture_paragraph):
                pdf_generator.generate_pdf_report(
                    "https://api.local",
                    ["https://api.local"],
                    [],
                    [],
                    str(path),
                )
        self.assertTrue(
            any("No attack paths identified" in item or "No evidence-backed attack paths" in item for item in captured)
        )


class AttackPathApiTests(unittest.TestCase):
    def test_scan_endpoint_passes_selected_profile_to_existing_scan_worker(self):
        with (
            patch("api_server._validate_outbound_target", return_value=(True, "")),
            patch("api_server._set_scan_state"),
            patch("api_server._update_scan_state"),
            patch("api_server.threading.Thread") as worker_thread,
            patch("api_server._watch_scan_timeout"),
        ):
            response = app.test_client().post(
                "/api/scan",
                json={"url": "https://api.example.test", "profile": "deep"},
            )

        self.assertEqual(response.status_code, 202, response.get_json())
        self.assertEqual(worker_thread.call_args_list[0].kwargs["args"][-1], "deep")

    def test_attack_path_endpoint_returns_stored_results(self):
        with patch("api_server._load_scan_for_response", return_value={
            "status": "completed",
            "attack_paths": [{"path_id": "path-1"}],
        }):
            response = app.test_client().get("/api/scan/scan-1/attack-paths")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {
            "scan_id": "scan-1",
            "attack_paths": [{"path_id": "path-1"}],
            "count": 1,
        })

    def test_attack_path_endpoint_returns_404_for_unknown_scan(self):
        with patch("api_server._load_scan_for_response", return_value=None):
            response = app.test_client().get("/api/scan/missing/attack-paths")
        self.assertEqual(response.status_code, 404)

    def test_import_scope_requires_same_origin(self):
        self.assertTrue(api_server._same_target_origin(
            "https://api.example.test/v1/users",
            "https://api.example.test",
        ))
        self.assertFalse(api_server._same_target_origin(
            "https://other.example.test/v1/users",
            "https://api.example.test",
        ))
        self.assertFalse(api_server._same_target_origin(
            "http://api.example.test/v1/users",
            "https://api.example.test",
        ))

    def test_upload_endpoint_requires_supported_definition(self):
        response = app.test_client().post(
            "/api/api/scan",
            data={"url": "https://api.example.test"},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Upload an OpenAPI", response.get_json()["error"])

    def test_openapi_upload_starts_existing_scan_worker_without_network_calls(self):
        worker_called = threading.Event()
        worker_args = []

        def fake_run_scan(*args):
            worker_args.extend(args)
            worker_called.set()

        with (
            patch("api_server._validate_outbound_target", return_value=(True, "")),
            patch("api_server.run_scan", side_effect=fake_run_scan),
            patch("api_server._watch_scan_timeout"),
        ):
            response = app.test_client().post(
                "/api/api/scan",
                data={
                    "url": "https://api.example.test",
                    "openapi": (BytesIO(b'{"openapi":"3.0.0","paths":{}}'), "api.json"),
                },
                content_type="multipart/form-data",
            )
            self.assertEqual(response.status_code, 202, response.get_json())
            self.assertTrue(worker_called.wait(3))

        self.assertEqual(worker_args[5], "scan")
        self.assertEqual(len(worker_args[6]["openapi"]), 1)
        staged_spec = Path(worker_args[6]["openapi"][0])
        deadline = time.monotonic() + 1
        while staged_spec.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(staged_spec.exists())


    def test_openapi_upload_is_enqueued_when_celery_is_enabled(self):
        with (
            patch.dict("os.environ", {"secprobe_ENABLE_CELERY": "true"}),
            patch("api_server._validate_outbound_target", return_value=(True, "")),
            patch("api_server._set_scan_state"),
            patch("scanner.core.worker.run_dast_scan_task.delay") as enqueue,
        ):
            response = app.test_client().post(
                "/api/api/scan",
                data={
                    "url": "https://api.example.test",
                    "openapi": (BytesIO(b'{"openapi":"3.0.0","paths":{}}'), "api.json"),
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 202, response.get_json())
        self.assertEqual(response.get_json()["status"], "queued")
        kwargs = enqueue.call_args.kwargs
        self.assertEqual(kwargs["scan_mode"], "scan")
        self.assertEqual(kwargs["import_config"]["api_uploads"][0]["importer"], "openapi")
        self.assertNotIn("content", kwargs["import_config"]["api_uploads"][0])


if __name__ == "__main__":
    unittest.main()
