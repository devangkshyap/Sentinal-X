from __future__ import annotations

import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import requests


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.core.sequence_runner import SequenceRunner, load_sequence_workflows
from scanner.security.api_validation import (
    PROFILE_DEFAULT_NUCLEI,
    PROFILE_DEPTHS,
    PROFILE_MAX_CRAWL_PAGES,
    PROFILE_MAX_HASH_ROUTES,
    ScanProfile,
    ScanRequestSchema,
    ValidationError,
)


def response(status_code: int, body: dict | None = None, location: str = "") -> requests.Response:
    result = requests.Response()
    result.status_code = status_code
    result.headers["Content-Type"] = "application/json"
    if location:
        result.headers["Location"] = location
    result._content = json.dumps(body or {}).encode()
    result.url = "https://api.example.test"
    return result


class SequenceWorkflowTests(unittest.TestCase):
    def test_scan_profile_values_have_expected_crawl_depths(self):
        self.assertEqual(PROFILE_DEPTHS[ScanProfile.QUICK], 1)
        self.assertEqual(PROFILE_DEPTHS[ScanProfile.STANDARD], 3)
        self.assertEqual(PROFILE_DEPTHS[ScanProfile.DEEP], 5)
        self.assertEqual(PROFILE_DEPTHS[ScanProfile.API], 3)
        self.assertEqual(PROFILE_DEPTHS[ScanProfile.FULL], 9)
        self.assertEqual(PROFILE_MAX_CRAWL_PAGES[ScanProfile.QUICK], 4)
        self.assertEqual(PROFILE_MAX_CRAWL_PAGES[ScanProfile.STANDARD], 12)
        self.assertEqual(PROFILE_MAX_CRAWL_PAGES[ScanProfile.DEEP], 24)
        self.assertEqual(PROFILE_MAX_CRAWL_PAGES[ScanProfile.API], 16)
        self.assertEqual(PROFILE_MAX_CRAWL_PAGES[ScanProfile.FULL], 40)
        self.assertLess(
            PROFILE_MAX_CRAWL_PAGES[ScanProfile.QUICK],
            PROFILE_MAX_CRAWL_PAGES[ScanProfile.STANDARD],
        )
        self.assertLess(
            PROFILE_MAX_CRAWL_PAGES[ScanProfile.STANDARD],
            PROFILE_MAX_CRAWL_PAGES[ScanProfile.DEEP],
        )
        self.assertLess(
            PROFILE_MAX_CRAWL_PAGES[ScanProfile.DEEP],
            PROFILE_MAX_CRAWL_PAGES[ScanProfile.FULL],
        )
        self.assertEqual(PROFILE_MAX_HASH_ROUTES[ScanProfile.QUICK], 3)
        self.assertEqual(PROFILE_MAX_HASH_ROUTES[ScanProfile.FULL], 15)
        self.assertTrue(PROFILE_DEFAULT_NUCLEI[ScanProfile.STANDARD])
        self.assertTrue(PROFILE_DEFAULT_NUCLEI[ScanProfile.FULL])
        self.assertFalse(PROFILE_DEFAULT_NUCLEI[ScanProfile.API])
        self.assertEqual(
            ScanRequestSchema(url="https://example.test", profile="deep").profile,
            ScanProfile.DEEP,
        )
        self.assertEqual(
            ScanRequestSchema(url="https://example.test", profile="api").profile,
            ScanProfile.API,
        )
        self.assertEqual(
            ScanRequestSchema(url="https://example.test", profile="full").profile,
            ScanProfile.FULL,
        )
        with self.assertRaises(ValidationError):
            ScanRequestSchema(url="https://example.test", profile="unbounded")

    def test_existing_workflow_format_loads_and_executes_multi_step_sequence(self):
        workflows = load_sequence_workflows({
            "name": "authenticated-resource-flow",
            "steps": [
                {
                    "name": "create-resource",
                    "method": "POST",
                    "url": "/api/resources",
                    "safe": True,
                    "json": {"name": "test"},
                    "extract": {"resource_id": "$.id"},
                    "assertions": [{"status_code": 201}],
                },
                {
                    "name": "read-resource",
                    "method": "GET",
                    "url": "/api/resources/{{resource_id}}",
                    "assertions": [{"status_code": 200}],
                },
            ],
        })
        runner = SequenceRunner(base_url="https://api.example.test")
        with patch.object(
            runner,
            "_send",
            side_effect=[response(201, {"id": "resource-7"}), response(200, {"id": "resource-7"})],
        ) as send:
            result = runner.run(workflows[0])

        self.assertEqual(result.status, "succeeded")
        self.assertEqual([step.status for step in result.steps], ["executed", "executed"])
        self.assertEqual(result.variables["resource_id"], "resource-7")
        self.assertEqual(send.call_args_list[1].args[1], "https://api.example.test/api/resources/resource-7")

    def test_invalid_workflow_shape_is_not_loaded(self):
        self.assertEqual(load_sequence_workflows({"name": "no steps"}), [])
        self.assertEqual(load_sequence_workflows([{"steps": []}]), [])

    def test_out_of_origin_sequence_step_is_skipped(self):
        runner = SequenceRunner(base_url="https://api.example.test")
        with patch.object(runner, "_send") as send:
            result = runner.run({
                "name": "out-of-scope",
                "steps": [{"method": "GET", "url": "https://other.example.test/"}],
            })
        self.assertEqual(result.steps[0].status, "skipped")
        self.assertIn("outside workflow scope", result.steps[0].reason)
        send.assert_not_called()

    def test_private_ip_sequence_step_is_blocked_without_lab_authorization(self):
        runner = SequenceRunner(base_url="http://127.0.0.1:8080")
        with patch.object(runner, "_send") as send:
            result = runner.run({
                "name": "blocked-private",
                "steps": [{"method": "GET", "url": "/admin"}],
            })
        self.assertEqual(result.steps[0].status, "skipped")
        self.assertIn("require lab mode", result.steps[0].reason)
        send.assert_not_called()

    def test_private_ip_sequence_step_is_permitted_only_when_explicitly_authorized(self):
        runner = SequenceRunner(
            base_url="http://127.0.0.1:8080",
            allow_private_targets=True,
        )
        with patch.object(runner, "_send", return_value=response(200)) as send:
            result = runner.run({
                "name": "authorized-lab",
                "steps": [{"method": "GET", "url": "/health"}],
            })
        self.assertEqual(result.steps[0].status, "executed")
        send.assert_called_once()

    def test_safe_sequence_blocks_all_state_changing_http_methods(self):
        class MethodCounterHandler(BaseHTTPRequestHandler):
            state_changing_requests = []

            def _record(self):
                type(self).state_changing_requests.append(self.command)
                self.send_response(204)
                self.end_headers()

            do_POST = _record
            do_PUT = _record
            do_PATCH = _record
            do_DELETE = _record

            def log_message(self, _format, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), MethodCounterHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        MethodCounterHandler.state_changing_requests.clear()
        try:
            runner = SequenceRunner(
                base_url=f"http://127.0.0.1:{server.server_port}",
                safety_mode="safe",
                allow_private_targets=True,
            )
            result = runner.run({
                "name": "blocked-state-changes",
                "steps": [
                    {"method": method, "url": "/resource"}
                    for method in ("POST", "PUT", "PATCH", "DELETE")
                ],
            })

            self.assertEqual([step.status for step in result.steps], [
                "skipped", "skipped", "skipped", "skipped",
            ])
            self.assertEqual(
                MethodCounterHandler.state_changing_requests,
                [],
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_workflow_cannot_escalate_scan_safety_mode_to_lab(self):
        runner = SequenceRunner(
            base_url="http://127.0.0.1:8080",
            safety_mode="safe",
        )
        with (
            patch.dict("os.environ", {"secprobe_ALLOW_PRIVATE_TARGETS": "false"}, clear=True),
            patch.object(runner, "_send") as send,
        ):
            result = runner.run({
                "name": "cannot-escalate",
                "safety_mode": "lab",
                "steps": [{"method": "GET", "url": "/admin"}],
            })
        self.assertEqual(result.steps[0].status, "skipped")
        self.assertIn("require lab mode", result.steps[0].reason)
        send.assert_not_called()

    def test_private_redirect_is_blocked_before_following_it(self):
        runner = SequenceRunner(base_url="https://api.example.test")

        class RedirectSession:
            def __init__(self):
                self.calls = []

            def request(self, method, url, **kwargs):
                self.calls.append((method, url, kwargs))
                return response(302, location="http://127.0.0.1/latest/meta-data")

        session = RedirectSession()
        runner.session = session
        result = runner.run({
            "name": "redirect-ssrf",
            "steps": [{"method": "GET", "url": "/redirect"}],
        })
        self.assertEqual(result.status, "failed")
        self.assertEqual(len(session.calls), 1)
        self.assertIn("outside the authorized target origin", result.steps[0].reason)

    def test_safe_mode_skips_unmarked_state_changing_requests(self):
        runner = SequenceRunner(base_url="https://api.example.test")
        with patch.object(runner, "_send") as send:
            result = runner.run({
                "name": "safe-default",
                "steps": [{"method": "DELETE", "url": "/api/resources/1"}],
            })
        self.assertEqual(result.steps[0].status, "skipped")
        self.assertIn("explicitly marked safe/disposable", result.steps[0].reason)
        send.assert_not_called()

    def test_workflow_cannot_override_authorized_base_origin(self):
        runner = SequenceRunner(base_url="https://api.example.test")
        with patch.object(runner, "_send") as send:
            result = runner.run({
                "name": "foreign-base",
                "base_url": "https://other.example.test",
                "steps": [{"method": "GET", "url": "/"}],
            })
        self.assertEqual(result.status, "skipped")
        self.assertEqual(result.failed_step, "workflow base_url")
        send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
