from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import sys


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.core.crawler import WebCrawler


class CrawlerAsyncContextTests(unittest.IsolatedAsyncioTestCase):
    async def test_crawl_works_when_called_from_an_active_event_loop(self):
        crawler = WebCrawler("https://example.test")
        discovered = {"urls": ["https://example.test"], "forms": [], "websockets": []}
        with (
            patch.object(crawler, "_playwright_available", return_value=True),
            patch.object(
                crawler,
                "_crawl_playwright_async",
                new=AsyncMock(return_value=discovered),
            ),
            patch.object(
                crawler,
                "_augment_with_openapi",
                side_effect=lambda results, callback: results,
            ),
            patch.object(
                crawler,
                "_augment_with_graphql",
                side_effect=lambda results, callback: results,
            ),
        ):
            result = crawler.crawl()

        self.assertEqual(result["urls"], ["https://example.test"])
        self.assertEqual(result["forms"], [])


if __name__ == "__main__":
    unittest.main()
