"""
crawler.py — Web Crawler with async Playwright SPA support
==========================================================

Architecture (v3 — async_playwright):
  - async_playwright for all JS-rendered pages (non-blocking I/O)
  - asyncio.run() wraps the async crawl inside the sync crawl() API
  - BFS queue with domcontentloaded (never hangs on SPAs)
  - Full fetch/XHR interception for API endpoint discovery
  - SPA hash route exploration for Angular/Vue apps
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from collections import deque
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlencode, urljoin, urlparse, urlunparse, parse_qs

import requests
from scanner.core.config import get_product_env
from scanner.core.models import AuthProfile
from scanner.core.deep_state import DeepStateMutator
from scanner.core.url_telemetry import URLTelemetry
from scanner.core.workflows import execute_workflow, load_workflows, workflow_matches
from scanner.utils.auth_manager import apply_browser_storage_auth
from scanner.utils.auth_profiles import apply_auth_profile_to_session, playwright_context_kwargs
from scanner.utils.request_metadata import flatten_json_fields

requests.packages.urllib3.disable_warnings()

# Extensions to skip (binary/static assets)
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".gz", ".tar", ".rar",
    ".mp4", ".mp3", ".avi", ".mov", ".webm",
    ".exe", ".dll", ".so", ".dylib",
    ".map",  # source maps (consider enabling if hunting secrets)
}

# URL patterns that look like API endpoints
API_PATH_PATTERNS = re.compile(
    r"(/api/|/v\d+/|/graphql|/rest/|/service/|/rpc/|\.json$|\.xml$)",
    re.IGNORECASE,
)

PAGE_TIMEOUT_MS = 10_000   # Navigation cap; hydration waits are separately bounded.
NAV_WAIT        = "domcontentloaded"  # FIX: was "networkidle"
MAX_SAFE_REDIRECTS = 10
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
OPENAPI_CANDIDATE_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/api/swagger.json",
    "/v3/api-docs",
)
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}


def _normalized_origin(url: str) -> Optional[Tuple[str, str, int]]:
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if scheme not in {"http", "https"} or not hostname or parsed.username or parsed.password:
        return None
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    return scheme, hostname, port


def _env_bool(name: str, default: bool = False) -> bool:
    raw = (
        get_product_env(name)
        if name.startswith("SECPROBE_")
        else os.environ.get(name)
    )
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _bounded_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        raw = (
            get_product_env(name, str(default))
            if name.startswith("SECPROBE_")
            else os.environ.get(name, str(default))
        )
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def _run_coroutine_sync(coroutine):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coroutine)

    with ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(asyncio.run, coroutine).result()


async def _await_cleanup(awaitable: Awaitable[Any]) -> Any:
    cleanup_task = asyncio.ensure_future(awaitable)
    cancellation_received = False
    while True:
        try:
            result = await asyncio.shield(cleanup_task)
            break
        except asyncio.CancelledError:
            cancellation_received = True
            if cleanup_task.done():
                break

    result = cleanup_task.result()
    if cancellation_received:
        raise asyncio.CancelledError
    return result


class WebCrawler:

    def __init__(self, base_url: str, max_depth: int = 3, timeout: int = 10,
                 session: Optional[requests.Session] = None,
                 workflows: Optional[Any] = None,
                 discovery_callback: Optional[Callable[[str, Any], None]] = None,
                 auth_profile: Optional[AuthProfile] = None,
                 storage_state_path: Optional[str] = None,
                 max_pages: Optional[int] = None,
                 max_hash_routes: int = 8,
                 allow_deep_state: bool = False,
                 url_telemetry: Optional[URLTelemetry] = None):
        self.base_url  = base_url.rstrip("/")
        self.max_depth = max_depth
        self.timeout   = timeout
        self.domain    = (urlparse(base_url).hostname or "").strip("[]").rstrip(".").lower()
        self._target_origin = _normalized_origin(base_url)
        self.workflows = load_workflows(workflows)
        self.discovery_callback = discovery_callback
        self.auth_profile = auth_profile
        self.allow_deep_state = allow_deep_state
        self.url_telemetry = url_telemetry or URLTelemetry()
        self.max_hash_routes = max(0, min(int(max_hash_routes), 30))
        self._active_browser = None
        self._active_browser_context = None
        if storage_state_path and self.auth_profile is None:
            self.auth_profile = AuthProfile(
                profile_id="",
                name="storage-state",
                base_url=base_url,
                role="authenticated",
                auth_type="playwright_storage",
                storage_state_path=storage_state_path,
            )
        self._workflow_traces: List[Dict[str, Any]] = []
        self._deep_state_mutator = DeepStateMutator()
        self.metrics: Dict[str, Any] = {
            "browser_launch_count": 0,
            "browser_request_count": 0,
            "browser_policy_validation_count": 0,
            "browser_policy_validation_errors": 0,
            "browser_policy_blocked_count": 0,
            "browser_policy_validation_seconds_total": 0.0,
            "browser_policy_validation_max_seconds": 0.0,
            "browser_policy_validation_wait_seconds_total": 0.0,
            "browser_policy_check_seconds_total": 0.0,
            "browser_policy_check_max_seconds": 0.0,
            "browser_policy_validation_max_concurrency": 0,
            "browser_context_startup_seconds": 0.0,
            "browser_context_cleanup_seconds": 0.0,
            "browser_cleanup_seconds": 0.0,
            "api_request_count": 0,
            "playwright_startup_seconds": 0.0,
            "playwright_seconds": 0.0,
            "navigation_count": 0,
            "navigation_errors": 0,
            "navigation_timeouts": 0,
            "navigation_seconds_total": 0.0,
            "navigation_samples": [],
            "readiness_wait_seconds_total": 0.0,
            "readiness_wait_samples": [],
            "discovery_probe_count": 0,
            "discovery_probe_seconds": 0.0,
            "discovery_probe_errors": 0,
            "readiness_wait_count": 0,
            "readiness_wait_timeouts": 0,
            "readiness_wait_errors": 0,
            "redirect_count": 0,
            "failed_browser_request_count": 0,
            "route_revisit_count": 0,
            "queue_wait_seconds_total": 0.0,
            "max_queue_wait_seconds": 0.0,
            "visited_page_count": 0,
            "cleanup_completed": False,
            "networkidle_wait_count": 0,
            "deep_state_status": (
                "enabled" if allow_deep_state else "skipped_safe_mode"
            ),
        }
        page_limit = max_pages if max_pages is not None else 12
        self.max_pages = _bounded_int_env(
            "SECPROBE_MAX_CRAWL_PAGES", page_limit, 1, 100
        )
        self.page_timeout_ms = _bounded_int_env(
            "SECPROBE_PAGE_TIMEOUT_MS", PAGE_TIMEOUT_MS, 1000, 60_000
        )
        self.readiness_timeout_ms = _bounded_int_env(
            "SECPROBE_READINESS_TIMEOUT_MS", 1200, 0, 5000
        )
        self.lazy_content_wait_ms = _bounded_int_env(
            "SECPROBE_LAZY_CONTENT_WAIT_MS", 200, 0, 1000
        )
        self.hash_route_wait_ms = _bounded_int_env(
            "SECPROBE_HASH_ROUTE_WAIT_MS", 250, 0, 1500
        )
        self.discovery_timeout = min(
            max(1, int(timeout or 1)),
            _bounded_int_env("SECPROBE_DISCOVERY_TIMEOUT", 3, 1, 15),
        )
        self.max_api_requests = _bounded_int_env("SECPROBE_MAX_CRAWL_API_REQUESTS", 40, 1, 500)

        self.session = session or requests.Session()
        self.session.verify = True
        self._browser_policy_semaphore = None
        self._browser_policy_active = 0
        if "User-Agent" not in self.session.headers:
            self.session.headers.update({"User-Agent": "Mozilla/5.0 (VulnScanner)"})
        if self.auth_profile is not None:
            apply_auth_profile_to_session(self.auth_profile, self.session)

    def crawl(self, discovery_callback: Optional[Callable[[str, Any], None]] = None) -> Dict[str, Any]:
        """
        Crawl the target. Returns {"urls": [...], "forms": [...], "websockets": [...]}.

        Tries async Playwright first (JS-rendered SPA support).
        Falls back to BeautifulSoup (static HTML) if Playwright unavailable.
        """
        callback = discovery_callback or self.discovery_callback
        self.url_telemetry.discovered(self.base_url)
        self._workflow_traces = []
        crawl_started = time.perf_counter()
        if _env_bool("SECPROBE_DAST_STATIC_CRAWL", False):
            print("[Crawler] Hosted static crawl mode enabled")
            results = self._crawl_bs4(callback)
        elif self._playwright_available():
            print("[Crawler] Using async Playwright engine (JS rendering enabled)")
            results = _run_coroutine_sync(self._crawl_playwright_async(callback))
        else:
            print("[Crawler] Playwright not available — using BeautifulSoup (static only)")
            results = self._crawl_bs4(callback)
        results = self._augment_with_openapi(results, callback)
        results = self._augment_with_graphql(results, callback)
        results["workflow_traces"] = list(self._workflow_traces)
        results.setdefault("deep_state", [])
        for url in results.get("urls", []):
            self.url_telemetry.discovered(url)
        for form in results.get("forms", []):
            action = form.get("action") if isinstance(form, dict) else None
            if action:
                self.url_telemetry.discovered(action)
        results["url_telemetry"] = self.url_telemetry.snapshot()
        self.metrics["crawler_seconds"] = round(time.perf_counter() - crawl_started, 4)
        return results

    # ------------------------------------------------------------------
    # Async Playwright crawler
    # ------------------------------------------------------------------

    async def _crawl_playwright_async(
        self,
        discovery_callback: Optional[Callable[[str, Any], None]] = None,
    ) -> Dict[str, Any]:
        from playwright.async_api import async_playwright

        playwright_started = time.perf_counter()
        visited: Set[str]       = set()
        all_forms: List[Dict]   = []
        network_urls: Set[str]  = set()
        api_requests: List[Dict] = []
        api_seen: Set[str]       = set()
        websocket_targets: Dict[str, Dict[str, Any]] = {}
        published_websockets: Set[str] = set()
        executed_workflows: Set[str] = set()
        deep_state_reports: List[Dict[str, Any]] = []

        queue: deque = deque()
        queued_urls = {self.base_url}
        self._browser_policy_semaphore = asyncio.Semaphore(
            _bounded_int_env("SECPROBE_BROWSER_POLICY_CONCURRENCY", 16, 1, 32)
        )

        async with self._managed_playwright(async_playwright()) as pw:
            from scanner.utils.omen import get_omen_engine

            browser_started = time.perf_counter()
            browser = await get_omen_engine(pw).launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            self._active_browser = browser
            self.metrics["browser_launch_count"] += 1
            self.metrics["playwright_startup_seconds"] = round(
                self.metrics["playwright_startup_seconds"]
                + time.perf_counter() - browser_started,
                4,
            )
            context_started = time.perf_counter()
            context_options = {
                "ignore_https_errors": False,
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            }
            context_options.update(playwright_context_kwargs(self.auth_profile))
            context_options["ignore_https_errors"] = False
            context = await browser.new_context(
                **context_options,
            )
            self._active_browser_context = context
            await context.route("**/*", self._guard_browser_request)
            route_websocket = getattr(context, "route_web_socket", None)
            if route_websocket is not None:
                await route_websocket("**/*", self._guard_browser_websocket)

            await self._sync_cookies_async(context)
            self.metrics["browser_context_startup_seconds"] = round(
                time.perf_counter() - context_started, 4
            )

            queue.append((self.base_url, 0, time.perf_counter()))
            while queue and len(visited) < self.max_pages:
                url, depth, enqueued_at = queue.popleft()

                if url in visited or depth > self.max_depth:
                    if url in visited:
                        self.metrics["route_revisit_count"] += 1
                    elif depth > self.max_depth:
                        self.url_telemetry.skipped(url, "depth_limit")
                    continue
                if not self._same_domain(url):
                    self.url_telemetry.discovered(url)
                    self.url_telemetry.skipped(url, "out_of_scope")
                    continue

                visited.add(url)
                self.url_telemetry.discovered(url)
                self.metrics["visited_page_count"] = len(visited)
                queue_wait = max(0.0, time.perf_counter() - enqueued_at)
                self.metrics["queue_wait_seconds_total"] = round(
                    self.metrics["queue_wait_seconds_total"] + queue_wait, 4
                )
                self.metrics["max_queue_wait_seconds"] = round(
                    max(self.metrics["max_queue_wait_seconds"], queue_wait), 4
                )
                print(
                    f"[Crawler] navigation_{self.metrics['navigation_count'] + 1:04d} "
                    f"depth={depth}/{self.max_depth}"
                )

                page        = None
                page_urls:  Set[str] = set()
                page_forms: List[Dict] = []
                page_redirect_count = 0

                try:
                    page = await context.new_page()

                    def handle_request(req):
                        nonlocal page_redirect_count
                        req_url = req.url
                        res_type = req.resource_type
                        if not self._same_domain(req_url):
                            if res_type in ("document", "fetch", "xhr"):
                                self.url_telemetry.discovered(req_url)
                                self.url_telemetry.skipped(req_url, "out_of_scope")
                            return
                        self.metrics["browser_request_count"] += 1
                        if req.redirected_from is not None:
                            self.metrics["redirect_count"] += 1
                            page_redirect_count += 1
                        if self._skip_url(req_url):
                            return
                        base_req_url = req_url.split("?")[0]
                        network_urls.add(base_req_url)
                        if res_type in ("fetch", "xhr"):
                            self._record_browser_api_request(
                                req,
                                api_requests,
                                api_seen,
                                network_urls,
                            )

                    def handle_websocket(ws):
                        ws_url = ws.url
                        if not self._same_domain(self._http_url_equivalent(ws_url)):
                            return
                        target = websocket_targets.setdefault(
                            ws_url,
                            {
                                "url": ws_url,
                                "messages": [],
                                "responses": [],
                                "extra_headers": self._replayable_headers(dict(self.session.headers or {})),
                                "_source": "playwright-websocket",
                            },
                        )
                        try:
                            ws.on(
                                "framesent",
                                lambda payload: self._record_websocket_frame(target["messages"], payload),
                            )
                        except Exception:
                            pass
                        try:
                            ws.on(
                                "framereceived",
                                lambda payload: self._record_websocket_frame(target["responses"], payload),
                            )
                        except Exception:
                            pass

                    page.on("request", handle_request)

                    def handle_response(response):
                        self._record_browser_api_response(response)

                    page.on("response", handle_response)

                    def handle_request_failed(request):
                        self.metrics["failed_browser_request_count"] += 1
                        if request.resource_type in {"document", "fetch", "xhr"}:
                            self.url_telemetry.failed(request.url, "request_error")

                    page.on("requestfailed", handle_request_failed)
                    page.on("websocket", handle_websocket)

                    # ── Navigation: load the page ──────────────────────
                    navigation_started = time.perf_counter()
                    navigation_started_utc = datetime.now(timezone.utc).isoformat(
                        timespec="milliseconds"
                    ).replace("+00:00", "Z")
                    navigation_outcome = "loaded"
                    self.metrics["navigation_count"] += 1
                    navigation_index = self.metrics["navigation_count"]
                    redirect_count_before = page_redirect_count
                    self.url_telemetry.attempted(url)
                    try:
                        response = await page.goto(
                            url,
                            wait_until=NAV_WAIT,
                            timeout=self.page_timeout_ms,
                        )
                        if response is None:
                            self.url_telemetry.failed(url, "navigation_error")
                        else:
                            self.url_telemetry.navigated(url)
                            if response.status >= 400:
                                self.url_telemetry.failed(url, "http_error")
                    except Exception as e:
                        navigation_outcome = "error"
                        self.metrics["navigation_errors"] += 1
                        self.url_telemetry.failed(url, "navigation_error")
                        if "timeout" in type(e).__name__.lower():
                            navigation_outcome = "timeout"
                            self.metrics["navigation_timeouts"] += 1
                        print(
                            f"[Crawler] navigation_{navigation_index:04d} "
                            f"navigation_{navigation_outcome} ({type(e).__name__})"
                        )
                    except asyncio.CancelledError:
                        self.url_telemetry.failed(url, "scan_cancelled")
                        raise
                    navigation_seconds = max(
                        0.0, time.perf_counter() - navigation_started
                    )
                    self.metrics["navigation_seconds_total"] = round(
                        self.metrics["navigation_seconds_total"] + navigation_seconds,
                        4,
                    )
                    if len(self.metrics["navigation_samples"]) < 100:
                        self.metrics["navigation_samples"].append({
                            "route_id": f"navigation_{navigation_index:04d}",
                            "started_at_utc": navigation_started_utc,
                            "completed_at_utc": datetime.now(timezone.utc).isoformat(
                                timespec="milliseconds"
                            ).replace("+00:00", "Z"),
                            "depth": depth,
                            "queue_wait_seconds": round(queue_wait, 4),
                            "duration_seconds": round(navigation_seconds, 4),
                            "redirect_count": page_redirect_count - redirect_count_before,
                            "outcome": navigation_outcome,
                        })

                    if self.readiness_timeout_ms and navigation_outcome == "loaded":
                        self.metrics["readiness_wait_count"] += 1
                        readiness_started = time.perf_counter()
                        readiness_outcome = "ready"
                        try:
                            await page.wait_for_selector(
                                'a[href], input, button, [role="link"], '
                                '[role="button"], form, textarea, select, '
                                '[ng-reflect-router-link]',
                                timeout=self.readiness_timeout_ms,
                            )
                        except Exception as e:
                            if "timeout" in type(e).__name__.lower():
                                self.metrics["readiness_wait_timeouts"] += 1
                                readiness_outcome = "timeout"
                            else:
                                self.metrics["readiness_wait_errors"] += 1
                                readiness_outcome = "error"
                        readiness_seconds = max(
                            0.0, time.perf_counter() - readiness_started
                        )
                        self.metrics["readiness_wait_seconds_total"] = round(
                            self.metrics["readiness_wait_seconds_total"]
                            + readiness_seconds,
                            4,
                        )
                        if len(self.metrics["readiness_wait_samples"]) < 100:
                            self.metrics["readiness_wait_samples"].append({
                                "route_id": f"navigation_{navigation_index:04d}",
                                "duration_seconds": round(readiness_seconds, 4),
                                "outcome": readiness_outcome,
                            })
                    await self._run_matching_workflows_async(page, url, executed_workflows)

                    # ── User interaction: uncover hidden content ───────
                    await self._simulate_user_interaction_async(page)
                    await self._sync_browser_state_async(page)

                    deep_state_report = {}
                    if self.allow_deep_state:
                        deep_state_report = await self._deep_state_mutator.mutate_page(page)
                        if deep_state_report.get("mutations") or deep_state_report.get("wizard", {}).get("clicked_steps"):
                            deep_state_reports.append({"url": url, **deep_state_report})
                            self._notify_discovery(discovery_callback, "deep-state", deep_state_reports[-1])
                            await self._sync_browser_state_async(page)

                    page_urls = await self._extract_links_async(page, url)
                    page_forms = await self._extract_forms_async(page, url)
                    page_urls.update(await self._extract_spa_routes_async(page))

                    if deep_state_report.get("mutations") or deep_state_report.get("wizard", {}).get("clicked_steps"):
                        page_urls.update(await self._extract_links_async(page, url))
                        page_urls.update(await self._extract_spa_routes_async(page))
                        page_forms.extend(await self._extract_forms_async(page, url))

                    if "#/" not in url:
                        hash_urls, hash_forms = await self._explore_hash_routes_async(
                            page, url, api_requests, api_seen, network_urls,
                        )
                        visited.update(hash_urls)
                        page_forms.extend(hash_forms)
                        network_urls.update(hash_urls)
                    self._notify_discoveries(discovery_callback, "url", list(page_urls))
                    self._notify_discoveries(discovery_callback, "form", page_forms)
                    for ws_url, target in websocket_targets.items():
                        if ws_url in published_websockets:
                            continue
                        published_websockets.add(ws_url)
                        self._notify_discovery(discovery_callback, "websocket", target)

                except Exception as e:
                    self.url_telemetry.failed(url, "navigation_error")
                    print(
                        f"[Crawler] navigation_{self.metrics['navigation_count']:04d} "
                        f"processing_error ({type(e).__name__})"
                    )
                finally:
                    if page:
                        try:
                            await _await_cleanup(page.close())
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            self.metrics["cleanup_errors"] = (
                                self.metrics.get("cleanup_errors", 0) + 1
                            )
                            print(
                                "[Crawler] Page cleanup failed "
                                f"({type(exc).__name__})."
                            )

                all_forms.extend(page_forms)
                remaining_slots = max(0, self.max_pages - len(visited) - len(queue))
                for link in list(page_urls)[:remaining_slots]:
                    if "#/" in link:
                        continue
                    if link not in visited and link not in queued_urls:
                        queued_urls.add(link)
                        queue.append((link, depth + 1, time.perf_counter()))
                queued_page_urls = {
                    link for link in page_urls
                    if "#/" not in link and link not in visited and link not in queued_urls
                }
                for link in queued_page_urls:
                    self.url_telemetry.skipped(link, "page_limit")

            for queued_url, _, _ in queue:
                self.url_telemetry.skipped(queued_url, "page_limit")

        extra = set()
        extra.update(self._fetch_robots_txt())
        extra.update(self._fetch_sitemap())

        synthetic_forms = self._api_requests_to_forms(api_requests)
        all_forms.extend(synthetic_forms)
        if synthetic_forms:
            print(f"[Crawler] Converted {len(synthetic_forms)} API endpoints into injectable forms")
            self._notify_discoveries(discovery_callback, "form", synthetic_forms)

        all_urls = list(dict.fromkeys(
            list(visited) + list(network_urls) + list(extra)
        ))
        forms    = self._dedup_forms(all_forms)
        websockets = self._dedup_websocket_targets(list(websocket_targets.values()))

        print(f"[Crawler] Complete: {len(all_urls)} URLs, {len(forms)} forms, {len(websockets)} websockets")
        self.metrics["playwright_seconds"] = round(
            self.metrics["playwright_seconds"] + time.perf_counter() - playwright_started,
            4,
        )
        return {
            "urls": all_urls,
            "forms": forms,
            "websockets": websockets,
            "deep_state": deep_state_reports,
        }

    @asynccontextmanager
    async def _managed_playwright(self, playwright_manager: Any) -> AsyncIterator[Any]:
        self._active_browser = None
        self._active_browser_context = None
        async with playwright_manager as playwright:
            try:
                yield playwright
            finally:
                async def close_resources() -> None:
                    cleanup_ok = True
                    context = self._active_browser_context
                    browser = self._active_browser
                    cleanup_started = time.perf_counter()
                    if context is not None:
                        context_cleanup_started = time.perf_counter()
                        try:
                            await context.close()
                        except Exception as exc:
                            cleanup_ok = False
                            self.metrics["cleanup_errors"] = (
                                self.metrics.get("cleanup_errors", 0) + 1
                            )
                            print(
                                "[Crawler] Browser context cleanup failed "
                                f"({type(exc).__name__})."
                            )
                        finally:
                            self.metrics["browser_context_cleanup_seconds"] = round(
                                time.perf_counter() - context_cleanup_started, 4
                            )
                    if browser is not None:
                        try:
                            await browser.close()
                        except Exception as exc:
                            cleanup_ok = False
                            self.metrics["cleanup_errors"] = (
                                self.metrics.get("cleanup_errors", 0) + 1
                            )
                            print(
                                "[Crawler] Browser cleanup failed "
                                f"({type(exc).__name__})."
                            )
                    self.metrics["browser_cleanup_seconds"] = round(
                        time.perf_counter() - cleanup_started, 4
                    )
                    self.metrics["cleanup_completed"] = cleanup_ok
                    self._active_browser_context = None
                    self._active_browser = None

                await _await_cleanup(close_resources())

    # ------------------------------------------------------------------
    # Async Playwright helpers
    # ------------------------------------------------------------------

    async def _extract_links_async(self, page, base_url: str) -> Set[str]:
        links: Set[str] = set()
        try:
            hrefs = await page.evaluate("""
                () => Array.from(document.querySelectorAll('a[href]'))
                         .map(a => a.href)
            """)
            for href in hrefs:
                url = self._normalize_url(href, base_url)
                if not url:
                    continue
                self.url_telemetry.discovered(url)
                if not self._same_domain(url):
                    self.url_telemetry.skipped(url, "out_of_scope")
                elif self._skip_url(url):
                    self.url_telemetry.skipped(url, "unsupported_resource")
                elif self._is_logout_url(url):
                    self.url_telemetry.skipped(url, "logout_link")
                else:
                    links.add(url)
        except Exception:
            pass
        return links

    async def _extract_forms_async(self, page, base_url: str) -> List[Dict]:
        forms = []
        try:
            raw_forms = await page.evaluate("""
                () => {
                    const results = Array.from(document.querySelectorAll('form')).map(f => ({
                        action: f.action || '',
                        method: f.method || 'get',
                        inputs: Array.from(f.querySelectorAll('input,textarea,select')).map(i => ({
                            name:  i.name  || i.id || '',
                            type:  i.type  || 'text',
                            value: i.value || '',
                        })),
                        _source: 'form-tag',
                    }));
                    const orphanInputs = Array.from(
                        document.querySelectorAll('input, textarea, select')
                    ).filter(el => !el.closest('form'));
                    if (orphanInputs.length > 0) {
                        const containers = new Map();
                        for (const inp of orphanInputs) {
                            const container =
                                inp.closest('[role="form"], fieldset, dialog, section, .form, .login, .search, .auth, .signup, .register, .contact') ||
                                inp.parentElement;
                            const key = container || document.body;
                            if (!containers.has(key)) containers.set(key, []);
                            containers.get(key).push(inp);
                        }
                        for (const [container, inputs] of containers.entries()) {
                            const btn = container.querySelector(
                                'button[type="submit"], button:not([type]), input[type="submit"], [role="button"]'
                            );
                            let action = '';
                            if (btn) {
                                action = btn.getAttribute('formaction') || '';
                            }
                            if (!action) {
                                action = container.getAttribute('data-action') || container.getAttribute('action') || '';
                            }
                            results.push({
                                action: action || window.location.href,
                                method: 'post',
                                inputs: inputs.map(i => ({
                                    name:  i.name || i.id || i.getAttribute('aria-label') || i.placeholder || 'unknown',
                                    type:  i.type || 'text',
                                    value: i.value || '',
                                })),
                                _source: 'spa-floating',
                            });
                        }
                    }
                    return results;
                }
            """)
            for f in raw_forms:
                action = f.get("action") or base_url
                if not action.startswith("http"):
                    action = urljoin(base_url, action)
                if not self._same_domain(action):
                    continue
                inputs = [i for i in f.get("inputs", []) if i.get("name")]
                if inputs:
                    forms.append({
                        "action": action,
                        "method": f.get("method", "get").lower(),
                        "inputs": inputs,
                    })
        except Exception:
            pass
        return forms

    async def _extract_spa_routes_async(self, page) -> Set[str]:
        routes: Set[str] = set()
        try:
            next_data = await page.evaluate("() => window.__NEXT_DATA__")
            if next_data:
                for p in next_data.get("pages", []):
                    url = urljoin(self.base_url, p)
                    if self._same_domain(url):
                        routes.add(url)
                        self.url_telemetry.discovered(url)
                    else:
                        self.url_telemetry.discovered(url)
                        self.url_telemetry.skipped(url, "out_of_scope")
            app_routes = await page.evaluate("() => window.__routes || []")
            if isinstance(app_routes, list):
                for r in app_routes:
                    if isinstance(r, str) and r.startswith("/"):
                        url = urljoin(self.base_url, r)
                        if self._same_domain(url):
                            routes.add(url)
                            self.url_telemetry.discovered(url)
                        else:
                            self.url_telemetry.discovered(url)
                            self.url_telemetry.skipped(url, "out_of_scope")
        except Exception:
            pass
        return routes

    async def _simulate_user_interaction_async(self, page):
        try:
            await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            if self.lazy_content_wait_ms:
                await page.wait_for_timeout(self.lazy_content_wait_ms)
            await page.evaluate("window.scrollTo(0, 0)")
        except Exception:
            pass

    async def _explore_hash_routes_async(
        self, page, current_url, api_requests, api_seen, network_urls,
    ) -> Tuple[Set[str], List[Dict]]:
        discovered_urls: Set[str] = set()
        discovered_forms: List[Dict] = []
        try:
            hash_links = await page.evaluate("""
                () => {
                    const links = new Set();
                    document.querySelectorAll('a[href]').forEach(a => {
                        const href = a.getAttribute('href') || '';
                        const idx = href.indexOf('#/');
                        if (idx !== -1) {
                            links.add(href.substring(idx));
                        }
                    });
                    return Array.from(links);
                }
            """)
            if not hash_links:
                return discovered_urls, discovered_forms

            base = current_url.split("#")[0]
            if not base.endswith("/"):
                base += "/"
            print(f"[Crawler] SPA hash routes found: {len(hash_links)}")

            visited_hashes: Set[str] = set()
            for hash_route in hash_links[:self.max_hash_routes]:
                if hash_route in visited_hashes:
                    continue
                visited_hashes.add(hash_route)
                full_url = f"{base}{hash_route}"
                discovered_urls.add(full_url)
                self.url_telemetry.discovered(full_url)
                self.url_telemetry.attempted(full_url)
                print(f"[Crawler]   Visiting hash route: {hash_route}")
                try:
                    await page.evaluate("hash => window.location.hash = hash", hash_route)
                    if self.hash_route_wait_ms:
                        await page.wait_for_timeout(self.hash_route_wait_ms)
                    route_forms = await self._extract_forms_async(page, full_url)
                    discovered_forms.extend(route_forms)
                    self.url_telemetry.navigated(full_url)
                    if route_forms:
                        print(f"[Crawler]     -> {len(route_forms)} forms in {hash_route}")
                except asyncio.CancelledError:
                    self.url_telemetry.failed(full_url, "scan_cancelled")
                    raise
                except Exception:
                    self.url_telemetry.failed(full_url, "navigation_error")
            for hash_route in hash_links[self.max_hash_routes:]:
                full_url = f"{base}{hash_route}"
                self.url_telemetry.discovered(full_url)
                self.url_telemetry.skipped(full_url, "page_limit")
        except Exception:
            pass
        return discovered_urls, discovered_forms

    async def _sync_cookies_async(self, context):
        cookies = []
        for c in self.session.cookies:
            cookies.append({
                "name":   c.name,
                "value":  c.value,
                "domain": c.domain or self.domain,
                "path":   c.path or "/",
            })
        if cookies:
            await context.add_cookies(cookies)
            print(f"[Crawler] Synced {len(cookies)} session cookies to Playwright")

    async def _sync_browser_state_async(self, page):
        try:
            for cookie in await page.context.cookies():
                name = cookie.get("name")
                value = cookie.get("value")
                if name and value is not None:
                    self.session.cookies.set(
                        name,
                        value,
                        domain=cookie.get("domain"),
                        path=cookie.get("path", "/"),
                    )
        except Exception:
            pass

        try:
            storage = await page.evaluate(
                """
                () => ({
                    localStorage: Object.fromEntries(
                        Array.from({ length: window.localStorage.length }, (_, i) => {
                            const key = window.localStorage.key(i);
                            return [key, window.localStorage.getItem(key)];
                        })
                    ),
                    sessionStorage: Object.fromEntries(
                        Array.from({ length: window.sessionStorage.length }, (_, i) => {
                            const key = window.sessionStorage.key(i);
                            return [key, window.sessionStorage.getItem(key)];
                        })
                    ),
                })
                """
            )
        except Exception:
            storage = {}

        if apply_browser_storage_auth(self.session, storage):
            print("[Crawler] Promoted browser storage auth into the HTTP session")

    async def _run_matching_workflows_async(
        self,
        page: Any,
        current_url: str,
        executed_workflows: Set[str],
    ) -> None:
        if not self.workflows:
            return

        for workflow in self.workflows:
            workflow_name = str(workflow.get("name", "workflow"))
            if workflow.get("once", True) and workflow_name in executed_workflows:
                continue
            if not workflow_matches(workflow, current_url):
                continue

            trace = await execute_workflow(page, workflow, self.base_url, PAGE_TIMEOUT_MS)
            self._workflow_traces.append(
                {
                    "name": workflow_name,
                    "url": current_url,
                    "trace": trace,
                }
            )
            executed_workflows.add(workflow_name)
            if any(step.get("status") == "error" for step in trace):
                print(f"[Crawler] Workflow '{workflow_name}' hit an error on {current_url}")
            else:
                print(f"[Crawler] Workflow '{workflow_name}' executed on {current_url}")
            await self._sync_browser_state_async(page)

    def _notify_discovery(
        self,
        discovery_callback: Optional[Callable[[str, Any], None]],
        kind: str,
        item: Any,
    ) -> None:
        if kind == "url" and isinstance(item, str):
            self.url_telemetry.discovered(item)
        elif kind == "form" and isinstance(item, dict):
            action = item.get("action")
            if action:
                self.url_telemetry.discovered(str(action))
        if discovery_callback is None:
            return
        try:
            discovery_callback(kind, item)
        except Exception as exc:
            print(f"[Crawler] Discovery callback failed for {kind}: {exc}")

    def _notify_discoveries(
        self,
        discovery_callback: Optional[Callable[[str, Any], None]],
        kind: str,
        items: List[Any],
    ) -> None:
        for item in items:
            self._notify_discovery(discovery_callback, kind, item)

    def _record_browser_api_request(
        self,
        request: Any,
        api_requests: List[Dict[str, Any]],
        api_seen: Set[str],
        network_urls: Set[str],
    ) -> None:
        request_url = request.url
        if not self._same_domain(request_url):
            self.url_telemetry.discovered(request_url)
            self.url_telemetry.skipped(request_url, "out_of_scope")
            return
        self.url_telemetry.discovered(request_url)
        self.url_telemetry.attempted(request_url)
        base_url = request_url.split("?", 1)[0]
        network_urls.add(base_url)
        dedup_key = f"{request.method} {base_url}"
        if dedup_key in api_seen or len(api_requests) >= self.max_api_requests:
            if dedup_key not in api_seen:
                self.url_telemetry.skipped(request_url, "api_request_limit")
            return
        api_seen.add(dedup_key)
        api_request = {
            "url": request_url,
            "method": request.method.upper(),
            "post_data": None,
            "content_type": "",
            "headers": {},
        }
        try:
            api_request["post_data"] = request.post_data
        except Exception:
            pass
        try:
            headers = request.headers
            api_request["content_type"] = headers.get("content-type", "")
            api_request["headers"] = dict(headers)
        except Exception:
            pass
        api_requests.append(api_request)
        self.metrics["api_request_count"] += 1
        print(f"[Crawler]   API: {request.method} {base_url}")

    def _record_browser_api_response(self, response: Any) -> None:
        request = response.request
        if (
            request.resource_type == "fetch"
            or request.resource_type == "xhr"
        ) and self._same_domain(request.url) and response.status >= 400:
            self.url_telemetry.failed(request.url, "http_error")

    def _record_websocket_frame(self, bucket: List[Any], payload: Any) -> None:
        if payload in (None, ""):
            return
        if len(bucket) >= 10:
            return
        text = payload
        if isinstance(payload, bytes):
            text = payload.decode("utf-8", errors="ignore")
        bucket.append(text)

    def _http_url_equivalent(self, url: str) -> str:
        parsed = urlparse(str(url or ""))
        if parsed.scheme == "ws":
            return urlunparse(parsed._replace(scheme="http"))
        if parsed.scheme == "wss":
            return urlunparse(parsed._replace(scheme="https"))
        return str(url or "")

    def _api_requests_to_forms(self, api_requests: List[Dict]) -> List[Dict]:
        """
        Convert intercepted fetch/XHR requests into synthetic form dicts
        so injection modules (SQLi, XSS, etc.) can target them.
        """
        forms: List[Dict] = []

        for api in api_requests:
            url = api.get("url", "")
            method = api.get("method", "GET").lower()
            post_data = api.get("post_data")
            content_type = api.get("content_type", "")
            parsed = urlparse(url)
            base_url = urlunparse(parsed._replace(query="", fragment=""))
            action_url = base_url if method == "get" else urlunparse(parsed._replace(fragment=""))
            inputs: List[Dict] = []
            extra_headers = self._replayable_headers(api.get("headers", {}) or {})
            body_format = "form"
            is_graphql = False

            # Preserve POST query params on the replay URL instead of turning them into body fields.
            if parsed.query and method == "get":
                for key, values in parse_qs(parsed.query).items():
                    inputs.append({
                        "name": key,
                        "type": "text",
                        "value": values[0] if values else "",
                    })

            # Extract POST body parameters
            if post_data:
                if "application/json" in content_type:
                    try:
                        body = json.loads(post_data)
                        if isinstance(body, dict):
                            body_format = "json"
                            is_graphql = self._looks_like_graphql_request(url, content_type, body)
                            if is_graphql:
                                body_format = "graphql"
                            for key, val in flatten_json_fields(body).items():
                                inputs.append({
                                    "name": key,
                                    "type": "text",
                                    "value": val,
                                })
                    except (json.JSONDecodeError, TypeError):
                        pass
                elif "application/x-www-form-urlencoded" in content_type or not content_type:
                    try:
                        for key, values in parse_qs(post_data).items():
                            inputs.append({
                                "name": key,
                                "type": "text",
                                "value": values[0] if values else "",
                            })
                    except Exception:
                        pass

            if inputs:
                forms.append({
                    "action": action_url,
                    "method": method,
                    "inputs": inputs,
                    "extra_headers": extra_headers,
                    "content_type": content_type,
                    "body_format": body_format,
                    "graphql": is_graphql,
                    "_source": "network-intercept",
                })
            elif method != "get":
                # POST/PUT/DELETE with no extractable body - still worth testing
                forms.append({
                    "action": action_url,
                    "method": method,
                    "inputs": [{"name": "data", "type": "text", "value": ""}],
                    "extra_headers": extra_headers,
                    "content_type": content_type,
                    "body_format": body_format,
                    "graphql": is_graphql,
                    "_source": "network-intercept",
                })

        return forms

    def _detect_spa(self, page: Any) -> bool:
        """Detect if page is a React/Vue/Angular/modern SPA.

        Uses broad heuristics so we don't miss SPAs that tree-shake
        global framework objects (e.g. production Next.js builds).
        """
        try:
            indicators = page.evaluate("""
                () => ({
                    react:    !!(window.React || window.__REACT_DEVTOOLS_GLOBAL_HOOK__
                                 || document.querySelector('[data-reactroot]')
                                 || document.querySelector('#__next')
                                 || document.querySelector('#root')),
                    vue:      !!(window.Vue || window.__VUE__
                                 || document.querySelector('[data-v-]')
                                 || document.querySelector('#app')),
                    angular:  !!(window.angular || window.ng
                                 || document.querySelector('[ng-version]')
                                 || document.querySelector('app-root')),
                    next:     !!(window.__NEXT_DATA__ || window.__NUXT__),
                    generic:  !!(document.querySelector('script[src*="chunk"]')
                                 || document.querySelector('script[src*="bundle"]')
                                 || document.querySelector('script[type="module"]')),
                })
            """)
            return any(indicators.values())
        except Exception:
            return False

    # ------------------------------------------------------------------
    # BeautifulSoup fallback crawler
    # ------------------------------------------------------------------

    def _crawl_bs4(
        self,
        discovery_callback: Optional[Callable[[str, Any], None]] = None,
    ) -> Dict[str, Any]:
        try:
            from bs4 import BeautifulSoup
        except ImportError:
            print("[Crawler] BeautifulSoup not installed — install with: pip install beautifulsoup4")
            return {"urls": [self.base_url], "forms": [], "websockets": [], "deep_state": []}

        visited: Set[str]     = set()
        all_forms: List[Dict] = []

        # FIX: deque for O(1) popleft
        queue: deque = deque()
        queue.append((self.base_url, 0, time.perf_counter()))
        queued_urls = {self.base_url}

        while queue and len(visited) < self.max_pages:
            url, depth, enqueued_at = queue.popleft()

            if url in visited or depth > self.max_depth:
                if url in visited:
                    self.metrics["route_revisit_count"] += 1
                elif depth > self.max_depth:
                    self.url_telemetry.skipped(url, "depth_limit")
                continue
            if not self._same_domain(url):
                self.url_telemetry.discovered(url)
                self.url_telemetry.skipped(url, "out_of_scope")
                continue

            visited.add(url)
            self.url_telemetry.discovered(url)
            self.metrics["visited_page_count"] = len(visited)
            queue_wait = max(0.0, time.perf_counter() - enqueued_at)
            self.metrics["queue_wait_seconds_total"] = round(
                self.metrics["queue_wait_seconds_total"] + queue_wait, 4
            )
            self.metrics["max_queue_wait_seconds"] = round(
                max(self.metrics["max_queue_wait_seconds"], queue_wait), 4
            )

            try:
                navigation_started = time.perf_counter()
                self.metrics["navigation_count"] += 1
                self.url_telemetry.attempted(url)
                resp = self._safe_get(url)
                navigation_seconds = max(0.0, time.perf_counter() - navigation_started)
                self.metrics["navigation_seconds_total"] = round(
                    self.metrics["navigation_seconds_total"] + navigation_seconds, 4
                )
                if len(self.metrics["navigation_samples"]) < 100:
                    self.metrics["navigation_samples"].append({
                        "depth": depth,
                        "duration_seconds": round(navigation_seconds, 4),
                        "outcome": "loaded" if resp is not None else "failed",
                    })
                if resp is None:
                    continue
                if "text/html" not in resp.headers.get("content-type", ""):
                    continue
                soup = BeautifulSoup(resp.text, "html.parser")
            except Exception as exc:
                navigation_seconds = max(
                    0.0, time.perf_counter() - navigation_started
                )
                self.metrics["navigation_errors"] += 1
                self.url_telemetry.failed(url, "navigation_error")
                if isinstance(exc, requests.Timeout):
                    self.metrics["navigation_timeouts"] += 1
                self.metrics["navigation_seconds_total"] = round(
                    self.metrics["navigation_seconds_total"] + navigation_seconds, 4
                )
                if len(self.metrics["navigation_samples"]) < 100:
                    self.metrics["navigation_samples"].append({
                        "depth": depth,
                        "duration_seconds": round(navigation_seconds, 4),
                        "outcome": (
                            "timeout" if isinstance(exc, requests.Timeout) else "error"
                        ),
                    })
                continue

            # Links
            for tag in soup.find_all("a", href=True):
                link = self._normalize_url(tag["href"], url)
                if (
                    link
                ):
                    self.url_telemetry.discovered(link)
                    if not self._same_domain(link):
                        self.url_telemetry.skipped(link, "out_of_scope")
                        continue
                    if self._skip_url(link):
                        self.url_telemetry.skipped(link, "unsupported_resource")
                        continue
                    if self._is_logout_url(link):
                        self.url_telemetry.skipped(link, "logout_link")
                        continue
                    if (
                        link not in visited
                        and link not in queued_urls
                        and (len(visited) + len(queue)) < self.max_pages
                    ):
                        queued_urls.add(link)
                        queue.append((link, depth + 1, time.perf_counter()))
                    elif link not in visited and link not in queued_urls:
                        self.url_telemetry.skipped(link, "page_limit")
                    self._notify_discovery(discovery_callback, "url", link)

            # Forms
            for form in soup.find_all("form"):
                action = form.get("action", "") or url
                if not action.startswith("http"):
                    action = urljoin(url, action)
                inputs = []
                for inp in form.find_all(["input", "textarea", "select"]):
                    name = inp.get("name", "")
                    if name:
                        inputs.append({
                            "name":  name,
                            "type":  inp.get("type", "text"),
                            "value": inp.get("value", ""),
                        })
                if inputs:
                    form_record = {
                        "action": action,
                        "method": (form.get("method", "get") or "get").lower(),
                        "inputs": inputs,
                    }
                    all_forms.append(form_record)
                    self._notify_discovery(discovery_callback, "form", form_record)

        extra = set()
        extra.update(self._fetch_robots_txt())
        extra.update(self._fetch_sitemap())
        for candidate in extra:
            self.url_telemetry.discovered(candidate)

        all_urls = list(dict.fromkeys(list(visited) + list(extra)))
        forms    = self._dedup_forms(all_forms)

        print(f"[Crawler] BS4 complete: {len(all_urls)} URLs, {len(forms)} forms")
        self.metrics["cleanup_completed"] = True
        return {"urls": all_urls, "forms": forms, "websockets": [], "deep_state": []}

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _playwright_available(self) -> bool:
        try:
            import playwright
            return True
        except ImportError:
            return False

    def _sync_cookies(self, context: Any):
        """Copy requests.Session cookies into Playwright context."""
        cookies = []
        for c in self.session.cookies:
            cookies.append({
                "name":   c.name,
                "value":  c.value,
                "domain": c.domain or self.domain,
                "path":   c.path or "/",
            })
        if cookies:
            context.add_cookies(cookies)
            print(f"[Crawler] Synced {len(cookies)} session cookies to Playwright")

    def _normalize_url(self, href: str, base: str) -> Optional[str]:
        if not href:
            return None
        href = href.strip()
        if href.startswith(("mailto:", "tel:", "javascript:", "data:")):
            return None
        # Skip pure anchors (#section) but KEEP SPA hash routes (#/login)
        if href.startswith("#") and not href.startswith("#/"):
            return None
        url = urljoin(base, href)
        parsed = urlparse(url)
        origin = _normalized_origin(url)
        if origin is None:
            return None
        scheme, hostname, port = origin
        rendered_hostname = f"[{hostname}]" if ":" in hostname else hostname
        default_port = 443 if scheme == "https" else 80
        netloc = rendered_hostname if port == default_port else f"{rendered_hostname}:{port}"
        parsed = parsed._replace(
            scheme=scheme,
            netloc=netloc,
        )
        # Preserve SPA hash routes (e.g. #/login, #/register)
        if parsed.fragment and parsed.fragment.startswith("/"):
            return urlunparse(parsed)
        # Strip regular anchor fragments
        return urlunparse(parsed._replace(fragment=""))

    def _is_safe_crawl_url(self, url: str) -> bool:
        from scanner.security.ssrf_protection import SSRFProtector

        parsed = urlparse(url)
        return (
            parsed.scheme.lower() in {"http", "https"}
            and self._same_domain(url)
            and SSRFProtector.is_safe_url(url, allow_private=False)
        )

    async def _is_safe_browser_request(self, url: str) -> bool:
        started = time.perf_counter()
        semaphore = self._browser_policy_semaphore
        try:
            if semaphore is None:
                safe, policy_seconds = await asyncio.to_thread(
                    self._validate_browser_request_sync,
                    url,
                )
            else:
                wait_started = time.perf_counter()
                async with semaphore:
                    self.metrics["browser_policy_validation_wait_seconds_total"] = round(
                        self.metrics["browser_policy_validation_wait_seconds_total"]
                        + time.perf_counter() - wait_started,
                        4,
                    )
                    self._browser_policy_active += 1
                    self.metrics["browser_policy_validation_max_concurrency"] = max(
                        self.metrics["browser_policy_validation_max_concurrency"],
                        self._browser_policy_active,
                    )
                    try:
                        safe, policy_seconds = await asyncio.to_thread(
                            self._validate_browser_request_sync,
                            url,
                        )
                    finally:
                        self._browser_policy_active -= 1

            self.metrics["browser_policy_check_seconds_total"] = round(
                self.metrics["browser_policy_check_seconds_total"] + policy_seconds,
                4,
            )
            self.metrics["browser_policy_check_max_seconds"] = round(
                max(self.metrics["browser_policy_check_max_seconds"], policy_seconds),
                4,
            )
            return safe
        except Exception as exc:
            self.metrics["browser_policy_validation_errors"] += 1
            print(
                "[Crawler] Browser request policy validation failed "
                f"({type(exc).__name__}); request blocked."
            )
            return False
        finally:
            duration = max(0.0, time.perf_counter() - started)
            self.metrics["browser_policy_validation_count"] += 1
            self.metrics["browser_policy_validation_seconds_total"] = round(
                self.metrics["browser_policy_validation_seconds_total"] + duration,
                4,
            )
            self.metrics["browser_policy_validation_max_seconds"] = round(
                max(
                    self.metrics["browser_policy_validation_max_seconds"],
                    duration,
                ),
                4,
            )

    def _validate_browser_request_sync(self, url: str) -> Tuple[bool, float]:
        started = time.perf_counter()
        safe = self._is_safe_crawl_url(url)
        return safe, max(0.0, time.perf_counter() - started)

    async def _guard_browser_request(self, route: Any) -> None:
        request_url = route.request.url
        scheme = urlparse(request_url).scheme.lower()
        if scheme in {"data", "blob", "about"}:
            await route.continue_()
            return
        safe = (
            scheme in {"http", "https"}
            and await self._is_safe_browser_request(request_url)
        )
        if not safe:
            self.metrics["browser_policy_blocked_count"] += 1
            if getattr(route.request, "resource_type", "") in {
                "document",
                "fetch",
                "xhr",
            }:
                self.url_telemetry.discovered(request_url)
                self.url_telemetry.skipped(request_url, "out_of_scope")
            print("[!] SSRF Protection: Blocked browser request outside the authorized target.")
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    async def _guard_browser_websocket(self, websocket_route: Any) -> None:
        websocket_url = self._http_url_equivalent(websocket_route.url)
        if not self._is_safe_crawl_url(websocket_url):
            self.url_telemetry.discovered(websocket_route.url)
            self.url_telemetry.skipped(websocket_route.url, "out_of_scope")
            print("[!] SSRF Protection: Blocked WebSocket outside the authorized target.")
            await websocket_route.close(code=1008, reason="Blocked by target policy")
            return

        server_route = websocket_route.connect_to_server()
        websocket_route.on_message(server_route.send)
        server_route.on_message(websocket_route.send)

    def _safe_get(self, url: str, timeout: Optional[int] = None):
        is_discovery_probe = timeout is not None
        probe_started = time.perf_counter()
        self.url_telemetry.discovered(url)
        if is_discovery_probe:
            self.metrics["discovery_probe_count"] += 1
        try:
            current_url = url
            for redirect_count in range(MAX_SAFE_REDIRECTS + 1):
                if not self._is_safe_crawl_url(current_url):
                    self.url_telemetry.skipped(current_url, "out_of_scope")
                    print("[!] SSRF Protection: Blocked crawl request outside authorized scope.")
                    return None
                self.url_telemetry.attempted(current_url)
                response = self.session.get(
                    current_url,
                    timeout=timeout if timeout is not None else self.timeout,
                    allow_redirects=False,
                )
                if response.status_code not in REDIRECT_STATUSES:
                    self.url_telemetry.navigated(current_url)
                    if response.status_code >= 400:
                        self.url_telemetry.failed(current_url, "http_error")
                    return response

                self.metrics["redirect_count"] += 1
                location = response.headers.get("Location")
                if not location:
                    self.url_telemetry.navigated(current_url)
                    return response
                if redirect_count >= MAX_SAFE_REDIRECTS:
                    response.close()
                    self.url_telemetry.failed(current_url, "navigation_error")
                    print("[!] SSRF Protection: Redirect limit reached.")
                    return None

                next_url = urljoin(current_url, location)
                self.url_telemetry.discovered(next_url)
                response.close()
                if not self._is_safe_crawl_url(next_url):
                    self.url_telemetry.skipped(next_url, "out_of_scope")
                    self.url_telemetry.failed(current_url, "policy_error")
                    print("[!] SSRF Protection: Blocked redirect outside authorized scope.")
                    return None
                current_url = next_url
            return None
        except requests.RequestException:
            self.url_telemetry.failed(current_url, "navigation_error")
            if is_discovery_probe:
                self.metrics["discovery_probe_errors"] += 1
            raise
        except Exception:
            self.url_telemetry.failed(current_url, "navigation_error")
            raise
        finally:
            if is_discovery_probe:
                self.metrics["discovery_probe_seconds"] = round(
                    self.metrics["discovery_probe_seconds"]
                    + time.perf_counter() - probe_started,
                    4,
                )

    def _same_domain(self, url: str) -> bool:
        origin = _normalized_origin(url)
        if origin == self._target_origin:
            return True
        if self._target_origin is None or origin is None:
            return False
        target_scheme, target_host, target_port = self._target_origin
        candidate_scheme, candidate_host, candidate_port = origin
        return (
            target_scheme == "http"
            and target_port == 80
            and candidate_scheme == "https"
            and candidate_port == 443
            and candidate_host == target_host
        )

    def _skip_url(self, url: str) -> bool:
        path = urlparse(url).path.lower()
        return any(path.endswith(ext) for ext in SKIP_EXTENSIONS)

    def _is_logout_url(self, url: str) -> bool:
        path = urlparse(url).path.lower()
        logout_keywords = ("logout", "signout", "log-out", "sign-out")
        return any(keyword in path for keyword in logout_keywords)

    def _fetch_robots_txt(self) -> Set[str]:
        urls: Set[str] = set()
        try:
            resp = self._safe_get(
                f"{self.base_url}/robots.txt", timeout=self.discovery_timeout
            )
            if resp is None:
                return urls
            for line in resp.text.splitlines():
                if line.lower().startswith(("disallow:", "allow:")):
                    path = line.split(":", 1)[1].strip()
                    if path and path != "/":
                        url = urljoin(self.base_url, path)
                        if self._same_domain(url):
                            urls.add(url)
        except Exception:
            pass
        return urls

    def _fetch_sitemap(self) -> Set[str]:
        urls: Set[str] = set()
        try:
            resp = self._safe_get(
                f"{self.base_url}/sitemap.xml", timeout=self.discovery_timeout
            )
            if resp is None:
                return urls
            for match in re.findall(r"<loc>(.*?)</loc>", resp.text):
                url = match.strip()
                if self._same_domain(url) and not self._skip_url(url):
                    urls.add(url)
        except Exception:
            pass
        return urls

    def _augment_with_openapi(
        self,
        results: Dict[str, Any],
        discovery_callback: Optional[Callable[[str, Any], None]] = None,
    ) -> Dict[str, Any]:
        spec_doc, spec_url = self._fetch_openapi_spec()
        if not spec_doc:
            return results

        spec_urls, spec_forms = self._openapi_to_targets(spec_doc, spec_url)
        if spec_urls or spec_forms:
            print(
                f"[Crawler] OpenAPI import: {len(spec_urls)} URLs, "
                f"{len(spec_forms)} forms from {spec_url}"
            )
            self._notify_discoveries(discovery_callback, "url", spec_urls)
            self._notify_discoveries(discovery_callback, "form", spec_forms)

        merged_urls = list(dict.fromkeys(results.get("urls", []) + spec_urls))
        merged_forms = self._dedup_forms(results.get("forms", []) + spec_forms)
        return {
            "urls": merged_urls,
            "forms": merged_forms,
            "websockets": results.get("websockets", []),
            "deep_state": results.get("deep_state", []),
        }

    def _augment_with_graphql(
        self,
        results: Dict[str, Any],
        discovery_callback: Optional[Callable[[str, Any], None]] = None,
    ) -> Dict[str, Any]:
        forms = list(results.get("forms", []))
        urls = list(results.get("urls", []))
        if any(form.get("graphql") for form in forms):
            return results

        candidates = [
            url for url in urls
            if "/graphql" in str(url).lower()
        ]
        if not candidates:
            candidates = [
                urljoin(f"{self._origin_url()}/", "graphql"),
                urljoin(f"{self._origin_url()}/", "api/graphql"),
            ]

        synthetic_forms: List[Dict[str, Any]] = []
        for candidate in dict.fromkeys(candidates):
            try:
                resp = self._safe_get(candidate, timeout=self.discovery_timeout)
                if resp is None:
                    continue
            except Exception:
                continue

            text = (resp.text or "").lower()
            content_type = resp.headers.get("content-type", "").lower()
            if resp.status_code not in (200, 400, 405):
                continue
            if "graphql" not in candidate.lower() and "graphql" not in text and "json" not in content_type:
                continue

            synthetic_forms.append({
                "action": candidate,
                "method": "post",
                "inputs": [
                    {"name": "query", "type": "text", "value": "query IntrospectionQuery { __typename }"},
                ],
                "content_type": "application/json",
                "body_format": "graphql",
                "graphql": True,
                "_source": "graphql-probe",
            })

        if synthetic_forms:
            self._notify_discoveries(discovery_callback, "form", synthetic_forms)
            self._notify_discoveries(
                discovery_callback,
                "url",
                [form["action"] for form in synthetic_forms],
            )
            forms = self._dedup_forms(forms + synthetic_forms)
            urls = list(dict.fromkeys(urls + [form["action"] for form in synthetic_forms]))
        return {
            "urls": urls,
            "forms": forms,
            "websockets": results.get("websockets", []),
            "deep_state": results.get("deep_state", []),
        }

    def _fetch_openapi_spec(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        origin = self._origin_url()
        for candidate in OPENAPI_CANDIDATE_PATHS:
            spec_url = urljoin(f"{origin}/", candidate.lstrip("/"))
            try:
                resp = self._safe_get(spec_url, timeout=self.discovery_timeout)
                if resp is None:
                    continue
            except Exception:
                continue

            if resp.status_code != 200:
                continue

            doc = self._parse_openapi_document(resp.text)
            if self._looks_like_openapi(doc):
                return doc, spec_url
        return None, None

    def _parse_openapi_document(self, raw_text: str) -> Optional[Dict[str, Any]]:
        try:
            parsed = json.loads(raw_text)
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            try:
                import yaml

                parsed = yaml.safe_load(raw_text)
                return parsed if isinstance(parsed, dict) else None
            except Exception:
                return None

    def _looks_like_openapi(self, doc: Optional[Dict[str, Any]]) -> bool:
        if not isinstance(doc, dict):
            return False
        return bool(doc.get("paths")) and ("openapi" in doc or "swagger" in doc)

    def _openapi_to_targets(
        self, spec_doc: Dict[str, Any], spec_url: Optional[str]
    ) -> Tuple[List[str], List[Dict[str, Any]]]:
        urls: List[str] = []
        forms: List[Dict[str, Any]] = []
        paths = spec_doc.get("paths", {}) or {}

        for raw_path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            for method, operation in path_item.items():
                if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                    continue

                resolved_path = self._materialize_openapi_path(
                    raw_path, path_item, operation, spec_doc
                )
                if not resolved_path:
                    continue

                endpoint_url = urljoin(
                    f"{self._api_server_base(spec_doc, spec_url)}/",
                    resolved_path.lstrip("/"),
                )
                parameters = self._collect_openapi_parameters(path_item, operation)
                extra_headers, extra_cookies, extra_query = self._openapi_security_context(
                    spec_doc, path_item, operation
                )

                if method.lower() == "get":
                    query_params = {
                        param["name"]: self._sample_value_for_schema(
                            param.get("schema"), param.get("example"), spec_doc
                        )
                        for param in parameters
                        if param.get("in") == "query" and param.get("name")
                    }
                    query_params.update(extra_query)
                    if query_params:
                        urls.append(f"{endpoint_url}?{urlencode(query_params)}")
                    else:
                        urls.append(endpoint_url)
                form = self._build_openapi_form(
                    endpoint_url,
                    method,
                    operation,
                    parameters,
                    spec_doc,
                    extra_headers,
                    extra_cookies,
                    extra_query,
                )
                if form:
                    forms.append(form)

        return urls, forms

    def _api_server_base(
        self, spec_doc: Dict[str, Any], spec_url: Optional[str]
    ) -> str:
        servers = spec_doc.get("servers") or []
        if servers:
            first = servers[0]
            if isinstance(first, dict) and first.get("url"):
                return urljoin((spec_url or self._origin_url()) + "/", first["url"])
        return self._origin_url()

    def _origin_url(self) -> str:
        parsed = urlparse(self.base_url)
        return f"{parsed.scheme}://{parsed.netloc}"

    def _collect_openapi_parameters(
        self, path_item: Dict[str, Any], operation: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        merged: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str]] = set()
        for source in (path_item.get("parameters") or [], operation.get("parameters") or []):
            for param in source:
                if not isinstance(param, dict):
                    continue
                key = (param.get("in", ""), param.get("name", ""))
                if key in seen:
                    continue
                seen.add(key)
                merged.append(param)
        return merged

    def _materialize_openapi_path(
        self,
        raw_path: str,
        path_item: Dict[str, Any],
        operation: Dict[str, Any],
        spec_doc: Dict[str, Any],
    ) -> Optional[str]:
        materialized = raw_path
        for param in self._collect_openapi_parameters(path_item, operation):
            if param.get("in") != "path" or not param.get("name"):
                continue
            placeholder = "{" + param["name"] + "}"
            sample = self._sample_value_for_schema(
                param.get("schema"), param.get("example"), spec_doc
            )
            materialized = materialized.replace(placeholder, str(sample))
        return None if "{" in materialized or "}" in materialized else materialized

    def _build_openapi_form(
        self,
        endpoint_url: str,
        method: str,
        operation: Dict[str, Any],
        parameters: List[Dict[str, Any]],
        spec_doc: Dict[str, Any],
        extra_headers: Dict[str, str],
        extra_cookies: Dict[str, str],
        extra_query: Dict[str, str],
    ) -> Optional[Dict[str, Any]]:
        request_body = operation.get("requestBody") or {}
        content = request_body.get("content") or {}
        header_inputs = self._build_openapi_param_inputs(parameters, "header", spec_doc)
        cookie_inputs = self._build_openapi_param_inputs(parameters, "cookie", spec_doc)
        query_inputs = self._build_openapi_param_inputs(parameters, "query", spec_doc)
        action_with_query = endpoint_url
        if extra_query and method.lower() != "get":
            parsed = urlparse(endpoint_url)
            action_with_query = urlunparse(parsed._replace(query=urlencode(extra_query)))

        for content_type in (
            "application/json",
            "application/xml",
            "text/xml",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
        ):
            media = content.get(content_type)
            if not isinstance(media, dict):
                continue

            schema = media.get("schema") or {}
            sample_body: Dict[str, Any] = {}
            if content_type in ("application/xml", "text/xml"):
                inputs = [{"name": "xml", "type": "text", "value": "<root>sample</root>"}]
            else:
                sample_body = self._sample_object_from_schema(schema, spec_doc)
                inputs = [
                    {"name": key, "type": "text", "value": value}
                    for key, value in flatten_json_fields(sample_body).items()
                ]
                if not inputs:
                    inputs = [{"name": "data", "type": "text", "value": ""}]

            return {
                "action": action_with_query,
                "method": method.lower(),
                "inputs": inputs,
                "header_inputs": header_inputs,
                "cookie_inputs": cookie_inputs,
                "extra_headers": extra_headers,
                "extra_cookies": extra_cookies,
                "content_type": content_type,
                "body_format": (
                    "graphql" if self._looks_like_graphql_request(endpoint_url, content_type, sample_body)
                    else "json" if content_type == "application/json"
                    else "xml" if content_type in ("application/xml", "text/xml")
                    else "form"
                ),
                "graphql": self._looks_like_graphql_request(endpoint_url, content_type, sample_body),
                "_source": "openapi",
            }
        if method.lower() == "get" and (header_inputs or cookie_inputs or query_inputs or extra_query):
            return {
                "action": endpoint_url,
                "method": "get",
                "inputs": [
                    *query_inputs,
                    *[
                        {"name": key, "type": "text", "value": value}
                        for key, value in extra_query.items()
                    ],
                ],
                "header_inputs": header_inputs,
                "cookie_inputs": cookie_inputs,
                "extra_headers": extra_headers,
                "extra_cookies": extra_cookies,
                "content_type": "text/plain",
                "body_format": "form",
                "_source": "openapi",
            }
        return None

    def _sample_object_from_schema(
        self, schema: Dict[str, Any], spec_doc: Dict[str, Any]
    ) -> Dict[str, str]:
        resolved = self._resolve_schema(schema, spec_doc)
        if not isinstance(resolved, dict):
            return {}

        example = resolved.get("example")
        if isinstance(example, dict):
            return {
                str(key): self._stringify_sample_value(value)
                for key, value in example.items()
            }

        properties = resolved.get("properties") or {}
        if not isinstance(properties, dict):
            return {}

        samples: Dict[str, str] = {}
        for name, prop_schema in properties.items():
            samples[name] = self._sample_value_for_schema(prop_schema, None, spec_doc)
        return samples

    def _build_openapi_param_inputs(
        self, parameters: List[Dict[str, Any]], location: str, spec_doc: Dict[str, Any]
    ) -> List[Dict[str, str]]:
        inputs: List[Dict[str, str]] = []
        for param in parameters:
            if param.get("in") != location or not param.get("name"):
                continue
            inputs.append({
                "name": param["name"],
                "type": "text",
                "value": self._sample_value_for_schema(
                    param.get("schema"), param.get("example"), spec_doc
                ),
            })
        return inputs

    def _openapi_security_context(
        self,
        spec_doc: Dict[str, Any],
        path_item: Dict[str, Any],
        operation: Dict[str, Any],
    ) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str]]:
        requirements = operation.get("security")
        if requirements is None:
            requirements = path_item.get("security")
        if requirements is None:
            requirements = spec_doc.get("security")
        if not requirements:
            return {}, {}, {}

        schemes = (
            spec_doc.get("components", {}).get("securitySchemes", {}) or {}
        )
        session_headers = dict(self.session.headers or {})
        session_cookies = {}
        try:
            session_cookies = {c.name: c.value for c in self.session.cookies}
        except Exception:
            session_cookies = dict(getattr(self.session, "cookies", {}) or {})
        session_query = dict(getattr(self.session, "_default_query_params", {}) or {})

        extra_headers: Dict[str, str] = {}
        extra_cookies: Dict[str, str] = {}
        extra_query: Dict[str, str] = {}

        for requirement in requirements:
            if not isinstance(requirement, dict):
                continue
            local_headers: Dict[str, str] = {}
            local_cookies: Dict[str, str] = {}
            local_query: Dict[str, str] = {}
            satisfied = True

            for scheme_name in requirement.keys():
                scheme = schemes.get(scheme_name)
                if not isinstance(scheme, dict):
                    satisfied = False
                    break

                scheme_type = scheme.get("type")
                if scheme_type == "http" and scheme.get("scheme", "").lower() == "bearer":
                    auth_header = session_headers.get("Authorization")
                    if auth_header:
                        local_headers["Authorization"] = auth_header
                    else:
                        satisfied = False
                        break
                elif scheme_type == "apiKey":
                    key_name = scheme.get("name")
                    location = scheme.get("in")
                    if location == "header" and key_name in session_headers:
                        local_headers[key_name] = session_headers[key_name]
                    elif location == "cookie" and key_name in session_cookies:
                        local_cookies[key_name] = session_cookies[key_name]
                    elif location == "query" and key_name in session_query:
                        local_query[key_name] = session_query[key_name]
                    else:
                        satisfied = False
                        break

            if satisfied:
                extra_headers.update(local_headers)
                extra_cookies.update(local_cookies)
                extra_query.update(local_query)
                return extra_headers, extra_cookies, extra_query

        return {}, {}, {}

    def _sample_value_for_schema(
        self,
        schema: Optional[Dict[str, Any]],
        explicit_example: Any,
        spec_doc: Dict[str, Any],
    ) -> str:
        if explicit_example is not None:
            return self._stringify_sample_value(explicit_example)

        resolved = self._resolve_schema(schema or {}, spec_doc)
        if not isinstance(resolved, dict):
            return "sample"
        if resolved.get("example") is not None:
            return self._stringify_sample_value(resolved["example"])
        if resolved.get("default") is not None:
            return self._stringify_sample_value(resolved["default"])

        enum = resolved.get("enum")
        if isinstance(enum, list) and enum:
            return self._stringify_sample_value(enum[0])

        schema_type = resolved.get("type")
        if schema_type in {"integer", "number"}:
            return "1"
        if schema_type == "boolean":
            return "true"
        if schema_type == "array":
            return ""
        return "sample"

    def _resolve_schema(
        self, schema: Dict[str, Any], spec_doc: Dict[str, Any]
    ) -> Dict[str, Any]:
        if not isinstance(schema, dict):
            return {}

        ref = schema.get("$ref")
        if not ref or not ref.startswith("#/"):
            return schema

        current: Any = spec_doc
        for part in ref[2:].split("/"):
            if not isinstance(current, dict):
                return schema
            current = current.get(part)

        if isinstance(current, dict):
            merged = deepcopy(current)
            merged.update({k: v for k, v in schema.items() if k != "$ref"})
            return merged
        return schema

    def _stringify_sample_value(self, value: Any) -> str:
        if isinstance(value, bool):
            return "true" if value else "false"
        if value is None:
            return ""
        return str(value)

    def _replayable_headers(self, headers: Dict[str, Any]) -> Dict[str, str]:
        ignored = {
            "host",
            "content-length",
            "accept-encoding",
            "connection",
            "origin",
            "referer",
            "cookie",
            "content-type",
        }
        replayable: Dict[str, str] = {}
        for name, value in (headers or {}).items():
            lower_name = str(name).lower()
            if lower_name in ignored:
                continue
            if lower_name == "authorization" or lower_name.startswith("x-"):
                replayable[str(name)] = str(value)
        return replayable

    def _looks_like_graphql_request(self, url: str, content_type: str, body: Any) -> bool:
        if "/graphql" in (url or "").lower():
            return True
        if "application/graphql" in str(content_type or "").lower():
            return True
        if isinstance(body, dict):
            query = str(body.get("query", "") or "")
            if any(key in body for key in ("query", "variables", "operationName")):
                return any(
                    token in query
                    for token in ("query ", "mutation ", "subscription ", "__schema", "__type")
                )
        if isinstance(body, str):
            return any(
                token in body
                for token in ("query ", "mutation ", "subscription ", "__schema", "__type")
            )
        return False

    def _dedup_forms(self, forms: List[Dict]) -> List[Dict]:
        seen:   Set[tuple]  = set()
        unique: List[Dict]  = []
        for f in forms:
            key = (
                f.get("action", ""),
                f.get("method", ""),
                f.get("content_type", ""),
                tuple(sorted(i.get("name", "") for i in f.get("inputs", []))),
            )
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    def _dedup_websocket_targets(self, targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen: Set[str] = set()
        unique: List[Dict[str, Any]] = []
        for target in targets:
            url = str(target.get("url", "") or "")
            if not url or url in seen:
                continue
            seen.add(url)
            unique.append(target)
        return unique
