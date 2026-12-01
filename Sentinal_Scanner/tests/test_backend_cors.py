from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from api_server import ALLOWED_ORIGINS, app, configured_allowed_origins
from scanner.core.product_identity import PRODUCT_NAME


class BackendCorsTests(unittest.TestCase):
    def test_8443_frontend_origin_is_always_allowed_for_local_development(self):
        self.assertIn("http://127.0.0.1:8443", ALLOWED_ORIGINS)
        self.assertIn("http://localhost:8443", ALLOWED_ORIGINS)

    def test_secprobe_origins_setting_takes_precedence_over_legacy_setting(self):
        with patch(
            "scanner.core.config.os.environ",
            {
                "SECPROBE_ALLOWED_ORIGINS": "https://frontend.example",
                "secprobe_ALLOWED_ORIGINS": "https://legacy.example",
            },
        ):
            origins = configured_allowed_origins()

        self.assertIn("https://frontend.example", origins)
        self.assertNotIn("https://legacy.example", origins)
        self.assertIn("http://127.0.0.1:8443", origins)

    def test_legacy_origins_setting_remains_supported(self):
        with patch(
            "scanner.core.config.os.environ",
            {
                "secprobe_ALLOWED_ORIGINS": "https://legacy.example",
            },
        ):
            origins = configured_allowed_origins()

        self.assertIn("https://legacy.example", origins)

    def test_health_route_allows_vite_development_origin(self):
        response = app.test_client().get(
            "/health",
            headers={"Origin": "http://127.0.0.1:8443"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.get_json(),
            {
                "status": "healthy",
                "service": "secprobe-a-api",
                "product": PRODUCT_NAME,
                "version": "4.0.0",
            },
        )
        self.assertEqual(
            response.headers.get("Access-Control-Allow-Origin"),
            "http://127.0.0.1:8443",
        )

    def test_api_route_allows_vite_development_origin(self):
        response = app.test_client().options(
            "/api/overview",
            headers={
                "Origin": "http://127.0.0.1:8443",
                "Access-Control-Request-Method": "GET",
            },
        )

        self.assertEqual(
            response.headers.get("Access-Control-Allow-Origin"),
            "http://127.0.0.1:8443",
        )


if __name__ == "__main__":
    unittest.main()
