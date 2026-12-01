from __future__ import annotations

import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from scanner.core.sequence_runner import SequenceRunner
from scanner.storage.repository import StorageRepository


class LocalWorkflowHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == "/login":
            self.send_response(204)
            self.send_header("Set-Cookie", "session=authorized; HttpOnly; Path=/")
            self.end_headers()
            return
        if self.path == "/logout":
            self.send_response(204)
            self.send_header("Set-Cookie", "session=; Max-Age=0; Path=/")
            self.end_headers()
            return
        self.send_error(404)

    def do_GET(self):
        if self.path == "/private" and self.headers.get("Cookie") == "session=authorized":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"authorized")
            return
        if self.path == "/private":
            self.send_error(401)
            return
        self.send_error(404)

    def log_message(self, _format, *_args):
        pass


class WorkflowCenterTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.repo = StorageRepository(str(Path(self.temp_dir.name) / "workflow-center.sqlite3"))

    def tearDown(self):
        self.repo.close()
        self.temp_dir.cleanup()

    def test_workflow_definitions_are_persistent_and_tenant_scoped(self):
        definition = {
            "type": "sequence",
            "name": "local auth flow",
            "continue_on_error": False,
            "steps": [{"name": "Login", "method": "POST", "url": "/login"}],
        }
        self.repo.save_workflow("workflow-1", "tenant-a", definition, "created", "created")
        saved = self.repo.get_workflow("workflow-1", "tenant-a")

        self.assertEqual(saved["name"], "local auth flow")
        self.assertIsNone(self.repo.get_workflow("workflow-1", "tenant-b"))
        self.assertEqual([item["workflow_id"] for item in self.repo.list_workflows("tenant-a")], ["workflow-1"])
        self.assertEqual(self.repo.list_workflows("tenant-b"), [])
        self.assertFalse(self.repo.delete_workflow("workflow-1", "tenant-b"))
        self.assertTrue(self.repo.delete_workflow("workflow-1", "tenant-a"))

    def test_saved_workflow_routes_validate_supported_relative_steps(self):
        valid = api_server._validated_workflow_definition({
            "type": "sequence",
            "name": "valid flow",
            "steps": [{"name": "Login", "method": "POST", "url": "/login"}],
        })
        self.assertEqual(valid["steps"][0]["method"], "POST")

        for bad_step in (
            {"name": "foreign", "method": "GET", "url": "https://other.example/"},
            {"name": "external", "method": "GET", "url": "//other.example/"},
            {"name": "unsafe field", "method": "GET", "url": "/ok", "allow_external": True},
            {"name": "unsupported action", "action": "evaluate", "url": "/"},
        ):
            with self.subTest(step=bad_step), self.assertRaises(ValueError):
                api_server._validated_workflow_definition({
                    "name": "invalid flow",
                    "steps": [bad_step],
                })

    def test_authenticated_local_sequence_emits_real_step_progress_and_cleans_up(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), LocalWorkflowHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        session = api_server.requests.Session()
        progress = []
        try:
            runner = SequenceRunner(
                base_url=f"http://127.0.0.1:{server.server_port}",
                session=session,
                safety_mode="lab",
                allow_private_targets=True,
            )
            result = runner.run(
                {
                    "name": "local authenticated workflow",
                    "steps": [
                        {"name": "Login", "method": "POST", "url": "/login"},
                        {"name": "Open protected endpoint", "method": "GET", "url": "/private"},
                        {"name": "Logout", "method": "POST", "url": "/logout"},
                    ],
                },
                progress_callback=lambda name, index, total, step, phase: progress.append(
                    (name, index, total, step.status if step else None, phase)
                ),
            )
            self.assertEqual(result.status, "succeeded")
            self.assertEqual([step.status for step in result.steps], ["executed"] * 3)
            self.assertEqual(session.cookies.get("session"), None)
            self.assertIn(("local authenticated workflow", 1, 3, None, "step_started"), progress)
            self.assertIn(("local authenticated workflow", 3, 3, "executed", "step_completed"), progress)
        finally:
            session.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_failed_local_sequence_reports_failure(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), LocalWorkflowHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        session = api_server.requests.Session()
        try:
            result = SequenceRunner(
                base_url=f"http://127.0.0.1:{server.server_port}",
                session=session,
                safety_mode="lab",
                allow_private_targets=True,
            ).run({
                "name": "unauthenticated protected endpoint",
                "steps": [{
                    "name": "Open protected endpoint",
                    "method": "GET",
                    "url": "/private",
                    "assertions": [{"status_code": 200}],
                }],
            })
            self.assertEqual(result.status, "failed")
            self.assertEqual(result.steps[0].status, "failed")
            self.assertEqual(result.steps[0].status_code, 401)
        finally:
            session.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_workflow_catalog_and_authorized_local_run_use_existing_scan_path(self):
        client = api_server.app.test_client()
        class DeferredThread:
            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                pass

        with (
            patch.object(api_server, "_storage_repo", return_value=self.repo),
            patch.object(api_server.threading, "Thread", DeferredThread),
            patch.dict("os.environ", {"secprobe_ENABLE_CELERY": "false"}),
        ):
            workflow_response = client.post(
                "/api/workflows",
                json={
                    "type": "sequence",
                    "name": "Local health sequence",
                    "steps": [{"name": "Health", "method": "GET", "url": "/health"}],
                },
            )
            self.assertEqual(workflow_response.status_code, 201)
            workflow_id = workflow_response.get_json()["workflow"]["workflow_id"]
            update_response = client.put(
                f"/api/workflows/{workflow_id}",
                json={
                    "type": "sequence",
                    "name": "Updated local health sequence",
                    "steps": [{"name": "Health", "method": "GET", "url": "/health"}],
                },
            )
            self.assertEqual(update_response.status_code, 200)
            self.assertEqual(
                update_response.get_json()["workflow"]["name"],
                "Updated local health sequence",
            )
            blocked_run_response = client.post(
                "/api/scan",
                json={
                    "workflow_id": workflow_id,
                    "url": "http://127.0.0.1:8765",
                    "depth": 1,
                    "timeout": 3,
                    "profile": "quick",
                    "workflow_variables": {},
                },
            )
            self.assertEqual(blocked_run_response.status_code, 400)
            run_response = client.post(
                "/api/scan",
                json={
                    "workflow_id": workflow_id,
                    "url": "http://127.0.0.1:8765",
                    "depth": 1,
                    "timeout": 3,
                    "profile": "quick",
                    "safety_mode": "lab",
                    "allow_private_targets": True,
                    "workflow_variables": {},
                },
            )
            self.assertEqual(run_response.status_code, 202, run_response.get_json())
            scan_id = run_response.get_json()["scan_id"]
            state = api_server._get_scan_state(scan_id)
            self.assertEqual(state["workflow_id"], workflow_id)
            self.assertEqual(state["workflow_status"], "queued")

            history = client.get("/api/workflows/history").get_json()["history"]
            self.assertEqual(history[0]["workflow_id"], workflow_id)
            delete_response = client.delete(f"/api/workflows/{workflow_id}")
            self.assertEqual(delete_response.status_code, 200)
            self.assertIsNone(self.repo.get_workflow(workflow_id, "org_secprobe_hq"))


if __name__ == "__main__":
    unittest.main()
