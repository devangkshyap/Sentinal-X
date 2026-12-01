from __future__ import annotations

import threading
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.modules.xss_scanner import XSSScanner, _PlaywrightPool


class _FakeContext:
    def __init__(self, thread_ids: list[int]) -> None:
        self.thread_ids = thread_ids

    def close(self) -> None:
        self.thread_ids.append(threading.get_ident())


class _FakeBrowser:
    def __init__(self, thread_ids: list[int]) -> None:
        self.thread_ids = thread_ids

    def new_context(self, **_kwargs) -> _FakeContext:
        self.thread_ids.append(threading.get_ident())
        return _FakeContext(self.thread_ids)

    def close(self) -> None:
        self.thread_ids.append(threading.get_ident())


class _FakePlaywright:
    def __init__(self, thread_ids: list[int]) -> None:
        self.thread_ids = thread_ids
        self.omen = self

    def start(self) -> "_FakePlaywright":
        self.thread_ids.append(threading.get_ident())
        return self

    def launch(self, **_kwargs) -> _FakeBrowser:
        self.thread_ids.append(threading.get_ident())
        return _FakeBrowser(self.thread_ids)

    def stop(self) -> None:
        self.thread_ids.append(threading.get_ident())


class PlaywrightPoolThreadTests(unittest.TestCase):
    def tearDown(self) -> None:
        pool = _PlaywrightPool._instance
        if pool is not None:
            pool.shutdown()

    def test_playwright_lifecycle_and_checks_stay_on_owner_thread(self):
        thread_ids: list[int] = []
        manager = _FakePlaywright(thread_ids)
        caller_thread = threading.get_ident()

        with patch("playwright.sync_api.sync_playwright", return_value=manager):
            pool = _PlaywrightPool.get_instance(pool_size=2)
            check_thread = pool.run_check(
                lambda _pool, _url, _marker: threading.get_ident(),
                "https://example.test",
                "marker",
            )
            owner_thread = pool._owner_thread_id
            pool.release()

        self.assertNotEqual(owner_thread, caller_thread)
        self.assertEqual(check_thread, owner_thread)
        self.assertTrue(thread_ids)
        self.assertEqual(set(thread_ids), {owner_thread})
        self.assertIsNone(_PlaywrightPool._instance)

    def test_reference_counting_and_repeated_shutdown_are_idempotent(self):
        thread_ids: list[int] = []
        manager = _FakePlaywright(thread_ids)

        with patch("playwright.sync_api.sync_playwright", return_value=manager):
            first = _PlaywrightPool.get_instance(pool_size=2)
            second = _PlaywrightPool.get_instance(pool_size=2)
            self.assertIs(first, second)
            self.assertEqual(first._users, 2)

            first.release()
            self.assertFalse(first._closed)
            first.release()
            self.assertTrue(first._closed)
            first.shutdown()

        self.assertIsNone(_PlaywrightPool._instance)
        self.assertIsNotNone(first._owner_thread_id)
        self.assertEqual(set(thread_ids), {first._owner_thread_id})

    def test_browser_initialization_failure_cleans_up_and_has_no_live_instance(self):
        caller_thread = threading.get_ident()

        with patch(
            "playwright.sync_api.sync_playwright",
            side_effect=RuntimeError("browser initialization failed"),
        ):
            pool = _PlaywrightPool.get_instance(pool_size=2)

        self.assertTrue(pool._unavailable)
        self.assertTrue(pool._closed)
        self.assertIsNone(_PlaywrightPool._instance)
        self.assertNotEqual(pool._owner_thread_id, caller_thread)
        self.assertIsNone(pool.run_check(lambda *_args: "unexpected", "https://example.test", "marker"))

    def test_check_exception_does_not_corrupt_pool_or_disable_it(self):
        thread_ids: list[int] = []
        manager = _FakePlaywright(thread_ids)

        with patch("playwright.sync_api.sync_playwright", return_value=manager):
            pool = _PlaywrightPool.get_instance(pool_size=1)
            with self.assertRaisesRegex(RuntimeError, "check failed"):
                pool.run_check(
                    lambda *_args: (_ for _ in ()).throw(RuntimeError("check failed")),
                    "https://example.test",
                    "marker",
                )
            result = pool.run_check(
                lambda _pool, _url, _marker: "pool remains usable",
                "https://example.test",
                "marker",
            )
            pool.release()

        self.assertEqual(result, "pool remains usable")
        self.assertIsNone(_PlaywrightPool._instance)

    def test_context_acquire_and_release_use_owner_thread(self):
        thread_ids: list[int] = []
        manager = _FakePlaywright(thread_ids)

        with patch("playwright.sync_api.sync_playwright", return_value=manager):
            pool = _PlaywrightPool.get_instance(pool_size=1)

            def acquire_release() -> int:
                ctx = pool.acquire_context()
                ctx_thread = threading.get_ident()
                pool.release_context(ctx)
                return ctx_thread

            ctx_thread = pool.run_check(
                lambda *_args: acquire_release(),
                "https://example.test",
                "marker",
            )
            owner_thread = pool._owner_thread_id
            pool.release()

        self.assertEqual(ctx_thread, owner_thread)

    def test_reflected_verification_uses_the_pool_owner_thread(self):
        thread_ids: list[int] = []
        manager = _FakePlaywright(thread_ids)
        scanner = XSSScanner(dom_enabled=False)
        caller_thread = threading.get_ident()

        with patch("playwright.sync_api.sync_playwright", return_value=manager):
            pool = scanner._get_pool()
            with patch.object(
                scanner,
                "_playwright_check",
                side_effect=lambda *_args: str(threading.get_ident()),
            ):
                result = scanner._verify_reflected_execution(
                    "https://example.test/search",
                    {"q": "<script>alert('marker')</script>"},
                    "q",
                    "<script>alert('marker')</script>",
                    "marker",
                )
            owner_thread = pool._owner_thread_id
            scanner.shutdown()

        self.assertNotEqual(owner_thread, caller_thread)
        self.assertEqual(result, str(owner_thread))
        self.assertTrue(thread_ids)
        self.assertEqual(set(thread_ids), {owner_thread})
