from __future__ import annotations

import asyncio
import io
import os
import sqlite3
import sys
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from _async_support import run_coroutine_sync


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from flask import Flask, jsonify
import api_server
from scanner.core.async_engine import AsyncHTTPSession
from scanner.core.crawler import WebCrawler
from scanner.security.enterprise_auth import require_api_key
from scanner.utils.redaction import redact_text


class _RedirectResponse:
    def __init__(self, status_code: int, location: str = ""):
        self.status_code = status_code
        self.headers = {"Location": location} if location else {}
        self.text = "response"
        self.closed = False

    def close(self):
        self.closed = True


class _FakeRequestsSession:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return next(self.responses)


class _AsyncContent:
    async def iter_chunked(self, _size):
        if False:
            yield b""


class _FakeAiohttpResponse:
    def __init__(self, status: int, location: str = ""):
        self.status = status
        self.headers = {"Location": location} if location else {}
        self.content = _AsyncContent()
        self.closed = False
        self.released = False

    def close(self):
        self.closed = True

    def release(self):
        self.released = True


class _FakeAiohttpSession:
    def __init__(self, response):
        self.response = response
        self.calls = []

    async def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.response


class SecurityHardeningTests(unittest.TestCase):
    def test_findings_pagination_rejects_non_integer_parameters(self):
        with patch.object(api_server, "_storage_repo", return_value=SimpleNamespace()):
            response = api_server.app.test_client().get(
                "/api/v1/findings?page=invalid&limit=25",
            )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.get_json(),
            {"error": "Page and limit must be integers."},
        )

    def test_findings_endpoint_does_not_leak_database_errors(self):
        class BrokenConnection:
            def execute(self, *_args, **_kwargs):
                raise RuntimeError(r"C:\private\reports\scanner.sqlite3")

        with patch.object(
            api_server,
            "_storage_repo",
            return_value=SimpleNamespace(conn=BrokenConnection()),
        ):
            response = api_server.app.test_client().get("/api/v1/findings")

        self.assertEqual(response.status_code, 500)
        self.assertEqual(
            response.get_json(),
            {"error": "Findings are temporarily unavailable."},
        )
        self.assertNotIn("scanner.sqlite3", response.get_data(as_text=True))

    def test_findings_endpoint_does_not_silently_drop_corrupt_records(self):
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute(
            "CREATE TABLE findings (raw_json TEXT, severity TEXT, created_at TEXT)"
        )
        connection.execute(
            "INSERT INTO findings VALUES (?, ?, ?)",
            ("{malformed", "HIGH", "2026-10-18T00:00:00Z"),
        )
        try:
            with patch.object(
                api_server,
                "_storage_repo",
                return_value=SimpleNamespace(conn=connection),
            ):
                response = api_server.app.test_client().get("/api/v1/findings")
        finally:
            connection.close()

        self.assertEqual(response.status_code, 500)
        self.assertEqual(
            response.get_json(),
            {"error": "Findings are temporarily unavailable."},
        )

    def test_http_auth_uses_validated_per_key_tenant_context(self):
        app = Flask(__name__)
        app.testing = True

        @app.get("/tenant")
        @require_api_key()
        def tenant():
            from flask import g

            return jsonify({"tenant_id": g.tenant_id, "role": g.role})

        contexts = (
            '{"tenant-a-key":{"role":"scanner","tenant_id":"tenant-a"},'
            '"tenant-b-key":{"role":"admin","tenant_id":"tenant-b"}}'
        )
        with (
            patch.dict(
                os.environ,
                {
                    "secprobebe_ENTERPRISE_AUTH": "true",
                    "secprobe_API_KEY_CONTEXTS": contexts,
                    "secprobe_API_TENANT_ID": "shared-fallback",
                },
                clear=False,
            ),
            patch(
                "scanner.security.enterprise_auth.configured_api_keys",
                return_value={"tenant-a-key", "tenant-b-key"},
            ),
        ):
            client = app.test_client()
            tenant_a = client.get("/tenant", headers={"X-API-KEY": "tenant-a-key"})
            tenant_b = client.get("/tenant", headers={"X-API-KEY": "tenant-b-key"})

        self.assertEqual(tenant_a.get_json(), {"tenant_id": "tenant-a", "role": "scanner"})
        self.assertEqual(tenant_b.get_json(), {"tenant_id": "tenant-b", "role": "admin"})

    def test_evidence_redaction_masks_authorization_cookies_and_passwords(self):
        evidence = (
            "Authorization: Basic dXNlcjp0b3Atc2VjcmV0\n"
            "Cookie: analytics_id=private-cookie; custom_session=private-session\n"
            "Set-Cookie: application_state=private-state; HttpOnly\n"
            'response={"password":"private-password with spaces"}'
        )

        redacted = redact_text(evidence)

        for secret in (
            "dXNlcjp0b3Atc2VjcmV0",
            "private-cookie",
            "private-session",
            "private-state",
            "private-password",
        ):
            self.assertNotIn(secret, redacted)
        self.assertIn("Authorization: [REDACTED]", redacted)
        self.assertIn("Cookie: [REDACTED]", redacted)
        self.assertIn("Set-Cookie: [REDACTED]", redacted)

    def test_crawler_blocks_redirects_outside_authorized_target(self):
        crawler = WebCrawler("https://example.test")
        redirect = _RedirectResponse(
            302,
            "http://127.0.0.1/latest/meta-data",
        )
        session = _FakeRequestsSession([redirect])
        crawler.session = session

        with patch(
            "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
            return_value=True,
        ):
            result = crawler._safe_get("https://example.test/start")

        self.assertIsNone(result)
        self.assertEqual(len(session.calls), 1)
        self.assertFalse(session.calls[0][1]["allow_redirects"])
        self.assertTrue(redirect.closed)

    def test_crawler_follows_safe_same_target_redirects_without_auto_follow(self):
        crawler = WebCrawler("https://example.test")
        final_response = _RedirectResponse(200)
        session = _FakeRequestsSession([
            _RedirectResponse(302, "/final"),
            final_response,
        ])
        crawler.session = session

        with patch(
            "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
            return_value=True,
        ):
            result = crawler._safe_get("https://example.test/start")

        self.assertIs(result, final_response)
        self.assertEqual(
            [call[0] for call in session.calls],
            ["https://example.test/start", "https://example.test/final"],
        )
        self.assertTrue(all(not call[1]["allow_redirects"] for call in session.calls))

    def test_playwright_request_guard_aborts_out_of_scope_url(self):
        crawler = WebCrawler("https://example.test")
        route = SimpleNamespace(
            request=SimpleNamespace(url="http://127.0.0.1/private"),
            continue_=AsyncMock(),
            abort=AsyncMock(),
        )

        with patch.object(crawler, "_is_safe_crawl_url", return_value=False):
            run_coroutine_sync(crawler._guard_browser_request(route))

        route.abort.assert_awaited_once_with("blockedbyclient")
        route.continue_.assert_not_awaited()

    def test_playwright_request_guard_blocks_file_urls(self):
        crawler = WebCrawler("https://example.test")
        route = SimpleNamespace(
            request=SimpleNamespace(url="file:///etc/passwd"),
            continue_=AsyncMock(),
            abort=AsyncMock(),
        )

        run_coroutine_sync(crawler._guard_browser_request(route))

        route.abort.assert_awaited_once_with("blockedbyclient")
        route.continue_.assert_not_awaited()

    def test_browser_policy_validation_runs_off_loop_with_bounded_concurrency(self):
        crawler = WebCrawler("https://example.test")
        worker_threads = set()

        def slow_validation(_url):
            worker_threads.add(threading.get_ident())
            started = time.perf_counter()
            time.sleep(0.04)
            return True, time.perf_counter() - started

        async def exercise():
            crawler._browser_policy_semaphore = asyncio.Semaphore(2)
            tasks = [
                asyncio.create_task(
                    crawler._is_safe_browser_request(
                        f"https://example.test/resource/{index}"
                    )
                )
                for index in range(6)
            ]
            heartbeat_ticks = 0

            async def heartbeat():
                nonlocal heartbeat_ticks
                while any(not task.done() for task in tasks):
                    heartbeat_ticks += 1
                    await asyncio.sleep(0.001)

            heartbeat_task = asyncio.create_task(heartbeat())
            results = await asyncio.gather(*tasks)
            await heartbeat_task
            return results, heartbeat_ticks

        with patch.object(
            crawler, "_validate_browser_request_sync", side_effect=slow_validation
        ):
            results, heartbeat_ticks = run_coroutine_sync(exercise())

        self.assertTrue(all(results))
        self.assertGreater(heartbeat_ticks, 5)
        self.assertTrue(worker_threads)
        self.assertNotIn(threading.get_ident(), worker_threads)
        self.assertEqual(crawler.metrics["browser_policy_validation_count"], 6)
        self.assertLessEqual(
            crawler.metrics["browser_policy_validation_max_concurrency"], 2
        )
        self.assertGreaterEqual(
            crawler.metrics["browser_policy_validation_max_concurrency"], 2
        )

    def test_browser_policy_validation_errors_fail_closed_without_logging_url(self):
        crawler = WebCrawler("https://example.test")
        crawler._browser_policy_semaphore = asyncio.Semaphore(1)
        secret_url = "https://example.test/path?token=private-value"

        output = io.StringIO()
        with (
            patch.object(
                crawler,
                "_validate_browser_request_sync",
                side_effect=OSError("private-value"),
            ),
            redirect_stdout(output),
        ):
            safe = run_coroutine_sync(crawler._is_safe_browser_request(secret_url))

        self.assertFalse(safe)
        self.assertEqual(crawler.metrics["browser_policy_validation_errors"], 1)
        self.assertEqual(crawler.metrics["browser_policy_validation_count"], 1)
        self.assertNotIn("private-value", output.getvalue())
        self.assertIn("OSError", output.getvalue())

    def test_async_http_blocks_unsafe_redirect_and_disables_auto_follow(self):
        client = AsyncHTTPSession(retries=1)
        response = _FakeAiohttpResponse(
            302,
            "http://127.0.0.1/latest/meta-data",
        )
        session = _FakeAiohttpSession(response)
        client._session = session
        client._semaphore = asyncio.Semaphore(1)

        with patch(
            "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
            return_value=True,
        ):
            result = run_coroutine_sync(client.get("https://example.test/start"))

        self.assertIsNone(result)
        self.assertEqual(len(session.calls), 1)
        self.assertFalse(session.calls[0][2]["allow_redirects"])
        self.assertTrue(response.closed)

    def test_async_connector_keeps_tls_verification_enabled(self):
        async def check_connector():
            client = AsyncHTTPSession(retries=1)
            await client.__aenter__()
            try:
                return client._session.connector._ssl
            finally:
                await client.__aexit__()

        self.assertTrue(run_coroutine_sync(check_connector()))


if __name__ == "__main__":
    unittest.main()
