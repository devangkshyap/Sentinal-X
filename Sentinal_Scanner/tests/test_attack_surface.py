from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import requests

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server
from scanner.core.crawler import WebCrawler


class LocalAttackSurfaceHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = f"""
                <html><body>
                  <a href="/api/v1/items?limit=1">Items API</a>
                  <a href="/graphql">GraphQL</a>
                  <form action="/search" method="get">
                    <input name="term" type="text">
                  </form>
                  <script>
                    fetch('/api/v1/items?limit=1');
                    new WebSocket(`ws://${{location.host}}/ws`);
                  </script>
                </body></html>
            """.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            key = self.headers["Sec-WebSocket-Key"]
            accept = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
            ).digest()).decode()
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.close_connection = True
            return
        if self.path == "/openapi.json":
            body = json.dumps({
                "openapi": "3.0.0",
                "info": {"title": "Local fixture", "version": "1"},
                "paths": {
                    "/v1/catalog": {
                        "get": {
                            "parameters": [{
                                "name": "category",
                                "in": "query",
                                "schema": {"type": "string"},
                            }],
                            "responses": {"200": {"description": "ok"}},
                        }
                    }
                },
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/graphql"):
            body = b'{"data":{"__typename":"Query"}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/v1/items"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"items":[]}')
            return
        self.send_error(404)

    def log_message(self, _format, *_args):
        pass


class SlowBackgroundRequestHandler(LocalAttackSurfaceHandler):
    def do_GET(self):
        if self.path == "/":
            body = b"<html><body><main>Ready</main><script>fetch('/slow')</script></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/slow":
            time.sleep(9)
            self.send_response(200)
            self.end_headers()
            return
        super().do_GET()


class AttackSurfaceTests(unittest.TestCase):
    def test_safe_mode_skips_discovered_state_changing_forms(self):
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

        class FormEngine:
            def scan_forms_sync(self, forms, _scanners, progress_cb=None):
                for form in forms:
                    requests.request(
                        form["method"],
                        form["action"],
                        timeout=1,
                    )
                if progress_cb:
                    progress_cb("form test invoked")
                return []

        server = ThreadingHTTPServer(("127.0.0.1", 0), MethodCounterHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        MethodCounterHandler.state_changing_requests.clear()
        forms = [
            {
                "action": f"http://127.0.0.1:{server.server_port}/resource",
                "method": method,
            }
            for method in ("POST", "PUT", "PATCH", "DELETE")
        ]
        try:
            findings, policy = api_server._scan_discovered_forms(
                FormEngine(),
                forms,
                [],
                "safe",
            )

            self.assertEqual(findings, [])
            self.assertEqual(policy["status"], "skipped_safe_mode")
            self.assertEqual(policy["discovered_form_count"], 4)
            self.assertEqual(policy["skipped_form_count"], 4)
            self.assertEqual(policy["scanned_form_count"], 0)
            self.assertEqual(
                MethodCounterHandler.state_changing_requests,
                [],
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_authorized_local_crawler_discoveries_build_real_surface_graph(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), LocalAttackSurfaceHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_port}"
        try:
            crawler = WebCrawler(base_url, max_depth=1, timeout=2)
            crawler.max_pages = 1
            with (
                patch.dict("os.environ", {"secprobebe_DAST_STATIC_CRAWL": "true"}),
                patch(
                    "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
                    side_effect=lambda url, **_kwargs: f"127.0.0.1:{server.server_port}" in url,
                ),
            ):
                discoveries = crawler.crawl()

            surface = api_server._attack_surface_data([("local-scan", {
                "target": base_url,
                "status": "completed",
                "urls": discoveries["urls"],
                "forms": discoveries["forms"],
                "websockets": discoveries["websockets"],
                "findings": [],
            })])
            self.assertEqual(crawler.metrics["visited_page_count"], 1)
            node_types = {node["type"] for node in surface["nodes"]}
            edges = {
                (edge["type"], edge["label"])
                for edge in surface["relationships"]
            }
            node_ids = {node["id"] for node in surface["nodes"]}

            self.assertIn("application", node_types)
            self.assertIn("domain", node_types)
            self.assertIn("endpoint", node_types)
            self.assertIn("parameter", node_types)
            self.assertIn("api", node_types)
            self.assertIn(("hosts_endpoint", "endpoint"), edges)
            self.assertIn(("accepts_parameter", "form field"), edges)
            self.assertIn(("discovered_as_api", "API"), edges)
            self.assertGreaterEqual(surface["summary"]["endpoints"], 4)
            self.assertGreaterEqual(surface["summary"]["apis"], 3)
            self.assertGreaterEqual(surface["summary"]["forms"], 2)
            self.assertEqual(surface["summary"]["findings"], 0)
            self.assertEqual(surface["summary"]["critical_exposure"], 0)
            self.assertTrue(any(node.get("graphql") for node in surface["nodes"] if node["type"] == "api"))
            self.assertEqual(surface["summary"]["websocket_endpoints"], 0)
            self.assertTrue(all(
                edge["source"] in node_ids and edge["target"] in node_ids
                for edge in surface["relationships"]
            ))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_authorized_local_browser_crawl_discovers_websocket(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), LocalAttackSurfaceHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_port}"
        try:
            crawler = WebCrawler(base_url, max_depth=0, timeout=2)
            crawler.max_pages = 1
            with (
                patch.dict("os.environ", {"secprobe_DAST_STATIC_CRAWL": "false"}),
                patch(
                    "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
                    side_effect=lambda url, **_kwargs: f"127.0.0.1:{server.server_port}" in url,
                ),
            ):
                discoveries = crawler.crawl()


            self.assertEqual(crawler.metrics["navigation_count"], 1)
            self.assertEqual(crawler.metrics["networkidle_wait_count"], 0)
            self.assertEqual(len(crawler.metrics["navigation_samples"]), 1)
            self.assertTrue(crawler.metrics["cleanup_completed"])
            self.assertEqual(
                crawler.metrics["deep_state_status"],
                "skipped_safe_mode",
            )
            scan_state = {
                "target": base_url,
                "status": "completed",
                "urls": discoveries["urls"],
                "forms": discoveries["forms"],
                "websockets": discoveries["websockets"],
                "findings": [],
            }
            surface = api_server._attack_surface_data([("local-browser-scan", scan_state)])

            self.assertTrue(any(
                target["url"] == f"ws://127.0.0.1:{server.server_port}/ws"
                for target in discoveries["websockets"]
            ))
            self.assertEqual(surface["summary"]["websocket_endpoints"], 1)
            self.assertTrue(any(
                node["type"] == "websocket"
                for node in surface["nodes"]
            ))

            with (
                patch.object(api_server, "_restore_scan_states"),
                patch.object(api_server, "_active_scan_items", return_value=[("local-browser-scan", scan_state)]),
                patch.object(api_server, "_storage_repo", return_value=None),
            ):
                response = api_server.app.test_client().get(
                    "/api/attack-surface?scan_id=local-browser-scan&type=websocket"
                )

            self.assertEqual(response.status_code, 200)
            result = response.get_json()
            self.assertEqual(result["summary"]["websocket_endpoints"], 1)
            self.assertEqual([node["type"] for node in result["nodes"]], ["websocket"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_browser_crawl_does_not_wait_for_background_request_idle(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), SlowBackgroundRequestHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_port}"
        try:
            crawler = WebCrawler(base_url, max_depth=0, timeout=2, max_pages=1)
            started = time.perf_counter()
            with (
                patch.dict("os.environ", {"secprobe_DAST_STATIC_CRAWL": "false"}),
                patch(
                    "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
                    side_effect=lambda url, **_kwargs: (
                        f"127.0.0.1:{server.server_port}" in url
                    ),
                ),
            ):
                crawler.crawl()
            elapsed = time.perf_counter() - started

            self.assertLess(elapsed, 9)
            self.assertLess(crawler.metrics["playwright_seconds"], 8)
            self.assertEqual(crawler.metrics["networkidle_wait_count"], 0)
            self.assertEqual(crawler.metrics["navigation_count"], 1)
            self.assertTrue(crawler.metrics["cleanup_completed"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_cancelled_browser_crawl_closes_browser_resources(self):
        navigation_started = asyncio.Event()

        async def blocked_navigation(*_args, **_kwargs):
            navigation_started.set()
            await asyncio.Future()

        page = SimpleNamespace(
            on=Mock(),
            goto=AsyncMock(side_effect=blocked_navigation),
            close=AsyncMock(),
        )
        context = SimpleNamespace(
            route=AsyncMock(),
            new_page=AsyncMock(return_value=page),
            close=AsyncMock(),
        )
        browser = SimpleNamespace(
            new_context=AsyncMock(return_value=context),
            close=AsyncMock(),
        )
        playwright = SimpleNamespace(
            omen=SimpleNamespace(launch=AsyncMock(return_value=browser)),
        )
        playwright_manager = MagicMock()
        playwright_manager.__aenter__ = AsyncMock(return_value=playwright)
        playwright_manager.__aexit__ = AsyncMock(return_value=False)
        crawler = WebCrawler(
            "https://example.test/cancel",
            max_depth=0,
            max_pages=1,
        )

        async def run_cancelled_crawl():
            task = asyncio.create_task(crawler._crawl_playwright_async())
            await asyncio.wait_for(navigation_started.wait(), timeout=5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        with patch(
            "playwright.async_api.async_playwright",
            return_value=playwright_manager,
        ):
            asyncio.run(run_cancelled_crawl())

        page.goto.assert_awaited_once()
        page.close.assert_awaited_once()
        context.close.assert_awaited_once()
        browser.close.assert_awaited_once()
        self.assertTrue(crawler.metrics["cleanup_completed"])
        self.assertEqual(crawler.metrics.get("cleanup_errors", 0), 0)
        telemetry = crawler.url_telemetry.snapshot()
        self.assertEqual(telemetry["attempted_url_count"], 1)
        self.assertEqual(telemetry["successfully_tested_url_count"], 0)

    def test_real_browser_cancellation_closes_browser_resources(self):
        try:
            from playwright.async_api import Browser, BrowserContext, BrowserType, async_playwright
        except ImportError:
            self.skipTest("Playwright Python package is not installed")

        request_started = threading.Event()
        allow_response = threading.Event()

        class CancellableNavigationHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                request_started.set()
                allow_response.wait(timeout=15)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body>late response</body></html>")
                except (ConnectionError, OSError):
                    pass

            def log_message(self, _format, *_args):
                pass

        server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            CancellableNavigationHandler,
        )
        server.daemon_threads = True
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        target_url = f"http://127.0.0.1:{server.server_port}/cancel"
        crawler = WebCrawler(target_url, max_depth=0, timeout=10, max_pages=1)
        resources = {}
        close_order = []
        task = None
        page_close_started = None
        page_close_release = None

        async def run_real_browser_crawl():
            nonlocal page_close_started, page_close_release, task
            page_close_started = asyncio.Event()
            page_close_release = asyncio.Event()

            async with async_playwright() as playwright:
                from scanner.utils.omen import get_omen_engine

                if not Path(get_omen_engine(playwright).executable_path).is_file():
                    self.skipTest(
                        "Omen browser executable is unavailable; "
                        "install it through the approved project setup"
                    )

                original_launch = BrowserType.launch
                original_new_context = Browser.new_context
                original_new_page = BrowserContext.new_page
                original_page_close = Page.close
                original_context_close = BrowserContext.close
                original_browser_close = Browser.close

                async def capture_launch(browser_type, *args, **kwargs):
                    browser = await original_launch(browser_type, *args, **kwargs)
                    resources["browser"] = browser
                    return browser

                async def capture_context(browser, *args, **kwargs):
                    context = await original_new_context(browser, *args, **kwargs)
                    resources["context"] = context
                    return context

                async def capture_page(context, *args, **kwargs):
                    page = await original_new_page(context, *args, **kwargs)
                    resources["page"] = page
                    return page

                async def gated_page_close(page, *args, **kwargs):
                    close_order.append("page")
                    page_close_started.set()
                    await page_close_release.wait()
                    return await original_page_close(page, *args, **kwargs)

                async def capture_context_close(context, *args, **kwargs):
                    close_order.append("context")
                    return await original_context_close(context, *args, **kwargs)

                async def capture_browser_close(browser, *args, **kwargs):
                    close_order.append("browser")
                    return await original_browser_close(browser, *args, **kwargs)

                with (
                    patch.object(BrowserType, "launch", capture_launch),
                    patch.object(Browser, "new_context", capture_context),
                    patch.object(BrowserContext, "new_page", capture_page),
                    patch.object(Page, "close", gated_page_close),
                    patch.object(BrowserContext, "close", capture_context_close),
                    patch.object(Browser, "close", capture_browser_close),
                    patch(
                        "scanner.security.ssrf_protection.SSRFProtector.is_safe_url",
                        side_effect=lambda url, **_kwargs: (
                            f"127.0.0.1:{server.server_port}" in url
                        ),
                    ),
                ):
                    task = asyncio.create_task(crawler._crawl_playwright_async())
                    observed = await asyncio.wait_for(
                        asyncio.to_thread(request_started.wait, 10),
                        timeout=12,
                    )
                    self.assertTrue(observed, "Browser navigation did not reach the local server")
                    task.cancel()
                    await asyncio.wait_for(page_close_started.wait(), timeout=10)
                    task.cancel()
                    page_close_release.set()
                    with self.assertRaises(asyncio.CancelledError):
                        await task

        try:
            from playwright.async_api import Page

            asyncio.run(run_real_browser_crawl())
            self.assertTrue(resources["page"].is_closed())
            self.assertEqual(resources["context"].pages, [])
            self.assertFalse(resources["browser"].is_connected())
            self.assertEqual(close_order, ["page", "context", "browser"])
            self.assertTrue(crawler.metrics["cleanup_completed"])
            self.assertEqual(crawler.metrics.get("cleanup_errors", 0), 0)
            telemetry = crawler.url_telemetry.snapshot()
            self.assertEqual(telemetry["attempted_url_count"], 1)
            self.assertEqual(telemetry["successfully_tested_url_count"], 0)
        finally:
            allow_response.set()
            if task is not None and not task.done():
                task.cancel()
                if page_close_release is not None:
                    page_close_release.set()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=5)

    def test_attack_surface_route_applies_scan_target_type_and_severity_filters(self):
        scan = {
            "target": "https://app.example.test",
            "status": "completed",
            "urls": ["https://app.example.test/api/v1/profile?user_id=7"],
            "forms": [],
            "websockets": [],
            "findings": [{
                "finding_id": "finding-1",
                "title": "Exposed profile",
                "severity": "critical",
                "url": "https://app.example.test/api/v1/profile?user_id=7",
                "param": "user_id",
            }],
        }
        client = api_server.app.test_client()
        with (
            patch.object(api_server, "_restore_scan_states"),
            patch.object(api_server, "_active_scan_items", return_value=[("scan-1", scan)]),
            patch.object(api_server, "_storage_repo", return_value=None),
        ):
            response = client.get("/api/attack-surface?scan_id=scan-1&type=finding&severity=critical")

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["summary"]["critical_exposure"], 1)
        self.assertEqual([node["type"] for node in result["nodes"]], ["finding"])
        self.assertNotIn("evidence", result["nodes"][0])
        graph_ids = {node["id"] for node in result["graph_nodes"]}
        self.assertTrue(any(node["type"] == "endpoint" for node in result["graph_nodes"]))
        finding_node = result["nodes"][0]["id"]
        self.assertTrue(any(
            edge["target"] == finding_node
            and edge["source"] in graph_ids
            and edge["type"] == "has_finding"
            for edge in result["relationships"]
        ))
        self.assertTrue(all(
            edge["source"] in graph_ids and edge["target"] in graph_ids
            for edge in result["relationships"]
        ))


if __name__ == "__main__":
    unittest.main()
