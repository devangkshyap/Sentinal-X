from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.core.live_scan import LiveDiscoveryScanner
from scanner.core.models import RequestCandidate
from scanner.importers.common import candidate_to_form, load_candidates_from_imports
from scanner.core.worker import _materialize_api_uploads, _remove_staged_uploads


class ApiImporterTests(unittest.TestCase):
    def test_openapi_importer_produces_existing_request_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api.json"
            path.write_text(json.dumps({
                "openapi": "3.0.0",
                "paths": {"/users": {"get": {"operationId": "listUsers"}}},
            }), encoding="utf-8")
            candidates, summary = load_candidates_from_imports(
                {"openapi": [str(path)]},
                base_url="https://api.example.test",
            )
        self.assertEqual(summary["openapi"], 1)
        self.assertEqual(candidates[0].url, "https://api.example.test/users")

    def test_identical_endpoint_from_openapi_and_postman_is_not_duplicated(self):
        with tempfile.TemporaryDirectory() as directory:
            openapi_path = Path(directory) / "api.json"
            openapi_path.write_text(json.dumps({
                "openapi": "3.0.0",
                "paths": {"/users": {"get": {"operationId": "listUsers"}}},
            }), encoding="utf-8")
            postman_path = Path(directory) / "collection.json"
            postman_path.write_text(json.dumps({
                "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                "item": [{
                    "name": "List users",
                    "request": {"method": "GET", "url": "https://api.example.test/users"},
                }],
            }), encoding="utf-8")
            candidates, _summary = load_candidates_from_imports(
                {
                    "openapi": [str(openapi_path)],
                    "postman": [str(postman_path)],
                },
                base_url="https://api.example.test",
            )

        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].url, "https://api.example.test/users")

    def test_postman_importer_produces_existing_request_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "collection.json"
            path.write_text(json.dumps({
                "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                "item": [{
                    "name": "List users",
                    "request": {"method": "GET", "url": "https://api.example.test/users"},
                }],
            }), encoding="utf-8")
            candidates, summary = load_candidates_from_imports(
                {"postman": [str(path)]},
                base_url="https://api.example.test",
            )
        self.assertEqual(summary["postman"], 1)
        self.assertEqual(candidates[0].source, "postman")

    def test_har_importer_produces_existing_request_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.har"
            path.write_text(json.dumps({
                "log": {"entries": [{
                    "request": {"method": "GET", "url": "https://api.example.test/users"},
                    "response": {"status": 200},
                }]},
            }), encoding="utf-8")
            candidates, summary = load_candidates_from_imports({"har": [str(path)]})
        self.assertEqual(summary["har"], 1)
        self.assertEqual(candidates[0].method, "GET")

    def test_graphql_importer_produces_query_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema.graphql"
            path.write_text("type Query { health: String }", encoding="utf-8")
            candidates, summary = load_candidates_from_imports(
                {"graphql": [str(path)]},
                base_url="https://api.example.test",
            )
        self.assertGreaterEqual(summary["graphql"], 1)
        self.assertTrue(any(candidate.url == "https://api.example.test" for candidate in candidates))
        self.assertTrue(any(candidate.name == "GraphQL query health" for candidate in candidates))

    def test_websocket_discovery_reuses_existing_scanner_hook(self):
        class MockWebSocketScanner:
            def __init__(self):
                self.targets = []

            def scan_target(self, target):
                self.targets.append(target)
                return []

        websocket_scanner = MockWebSocketScanner()
        live_scanner = LiveDiscoveryScanner(websocket_scanner=websocket_scanner)
        target = {"url": "wss://api.example.test/socket", "messages": []}
        live_scanner.handle_discovery("websocket", target)
        self.assertEqual(websocket_scanner.targets, [target])
        self.assertFalse(live_scanner.errors)

    def test_get_candidate_headers_are_carried_into_scanner_form(self):
        candidate = RequestCandidate(
            method="GET",
            url="https://api.example.test/users",
            headers={"Authorization": "Bearer test-token"},
            source="postman",
        )
        form = candidate_to_form(candidate)
        self.assertEqual(form["method"], "GET")
        self.assertEqual(form["extra_headers"]["Authorization"], "Bearer test-token")

    def test_celery_worker_materializes_api_uploads_for_existing_importers(self):
        imports, staged = _materialize_api_uploads({
            "api_uploads": [{
                "importer": "openapi",
                "filename": "api.json",
                "content_base64": base64.b64encode(b'{"openapi":"3.0.0"}').decode("ascii"),
            }],
            "websocket_urls": ["wss://api.example.test/socket"],
        })
        try:
            self.assertEqual(imports["websocket_urls"], ["wss://api.example.test/socket"])
            self.assertEqual(len(imports["openapi"]), 1)
            self.assertEqual(Path(imports["openapi"][0]).read_bytes(), b'{"openapi":"3.0.0"}')
        finally:
            _remove_staged_uploads(staged)
        self.assertFalse(Path(staged[0]).exists())

    def test_celery_worker_rejects_invalid_upload_payloads(self):
        invalid = {
            "api_uploads": [{
                "importer": "openapi",
                "filename": "api.yaml",
                "content_base64": "not valid base64",
            }]
        }
        with self.assertRaises(ValueError):
            _materialize_api_uploads(invalid)


if __name__ == "__main__":
    unittest.main()
