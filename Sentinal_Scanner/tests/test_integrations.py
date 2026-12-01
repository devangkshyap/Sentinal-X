from __future__ import annotations

import json
import hashlib
import hmac
import os
import socket
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import requests

from cryptography.fernet import Fernet

import sys

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.integrations.service import (
    IntegrationConfigurationError,
    IntegrationInputError,
    IntegrationService,
)
from scanner.security import enterprise_auth
import api_server


class IntegrationServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.database = Path(self.temp_dir.name) / "integrations.sqlite3"
        self.token = "ghp_SECURE_TEST_TOKEN_123"
        self.secret = "webhook-secret-never-persist-plaintext"
        self.service = IntegrationService(
            self.database,
            encryption_key=Fernet.generate_key(),
        )

    @staticmethod
    def _response(status_code, payload=None, headers=None):
        return SimpleNamespace(
            status_code=status_code,
            json=lambda: payload or {},
            headers=headers or {},
        )

    def test_github_auth_token_encryption_and_disconnect(self):
        with patch.object(
            self.service,
            "_github_get",
            return_value=self._response(200, {"login": "secprobe-test"}),
        ) as github_get:
            self.assertEqual(
                self.service.connect_github(self.token),
                {"status": "connected", "login": "secprobe-test"},
            )
        github_get.assert_called_once_with("/user", self.token)
        self.assertEqual(self.service.github_token(), self.token)
        self.assertEqual(self.service.status()["github"]["status"], "connected")

        with closing(sqlite3.connect(self.database)) as connection:
            stored = connection.execute(
                "SELECT github_token_enc FROM integrations WHERE tenant_id = 'org_secprobe_hq'"
            ).fetchone()[0]
        self.assertNotIn(self.token.encode(), stored)

        self.assertEqual(self.service.disconnect_github(), {"status": "disconnected"})
        self.assertIsNone(self.service.github_token())
        self.assertEqual(self.service.status()["github"]["status"], "disconnected")

    def test_invalid_github_auth_is_not_stored(self):
        with patch.object(
            self.service,
            "_github_get",
            return_value=self._response(401),
        ):
            with self.assertRaisesRegex(IntegrationInputError, "GitHub rejected the token"):
                self.service.connect_github(self.token)
        self.assertIsNone(self.service.github_token())

    def test_64_character_hex_encryption_key_is_accepted(self):
        hex_service = IntegrationService(
            Path(self.temp_dir.name) / "hex-key.sqlite3",
            encryption_key="a1" * 32,
        )
        with patch.object(
            hex_service,
            "_github_get",
            return_value=self._response(200, {"login": "secprobe-test"}),
        ):
            hex_service.connect_github(self.token)
        self.assertEqual(hex_service.github_token(), self.token)

    def test_repository_metadata_and_commits_use_authenticated_github_api(self):
        with patch.object(
            self.service,
            "_github_get",
            return_value=self._response(200, {"login": "secprobe-test"}),
        ):
            self.service.connect_github(self.token)
        responses = [
            self._response(200, {
                "full_name": "acme/service",
                "description": "Service repository",
                "default_branch": "main",
                "private": True,
                "html_url": "https://github.com/acme/service",
                "updated_at": "2026-10-09T00:00:00Z",
            }),
            self._response(200, [{
                "sha": "abc123",
                "html_url": "https://github.com/acme/service/commit/abc123",
                "commit": {
                    "message": "Fix validation\nmore detail",
                    "author": {"name": "Dev", "date": "2026-10-08T12:00:00Z"},
                },
            }]),
        ]
        with patch.object(self.service, "_github_get", side_effect=responses) as github_get:
            result = self.service.github_repository("acme/service")
        self.assertEqual(result["repository"]["full_name"], "acme/service")
        self.assertEqual(result["commits"][0]["message"], "Fix validation")
        self.assertEqual(github_get.call_args_list[0].args[0], "/repos/acme/service")
        self.assertEqual(
            github_get.call_args_list[1].args[0],
            "/repos/acme/service/commits?per_page=10",
        )

    def test_webhook_payload_is_signed_without_secrets_and_stored_encrypted(self):
        self.service.configure_webhook(
            url="https://hooks.example.com/secprobe",
            secret=self.secret,
            events=["scan_completed"],
        )
        with closing(sqlite3.connect(self.database)) as connection:
            url_cipher, secret_cipher = connection.execute(
                "SELECT webhook_url_enc, webhook_secret_enc FROM integrations WHERE tenant_id = 'org_secprobe_hq'"
            ).fetchone()
        self.assertNotIn(b"hooks.example.com", url_cipher)
        self.assertNotIn(self.secret.encode(), secret_cipher)
        with patch.object(self.service, "_post_webhook_once", return_value=204) as deliver:
            result = self.service.deliver_event(
                "scan_completed",
                {"scan": {"scan_id": "scan-123", "critical_finding_count": 0}},
            )
        self.assertEqual(result, {"ok": True, "attempts": 1, "status_code": 204})
        payload = deliver.call_args.args[2]
        self.assertEqual(payload["event"], "scan_completed")
        self.assertNotIn(self.secret, json.dumps(payload))
        self.assertEqual(self.service.status()["webhook"]["status"], "connected")

    def test_webhook_delivery_retries_bounded_transient_failure(self):
        self.service.configure_webhook(
            url="https://hooks.example.com/secprobe",
            secret=self.secret,
            events=["scan_failed"],
            retries=2,
        )
        with (
            patch.object(
                self.service,
                "_post_webhook_once",
                side_effect=[503, 204],
            ) as deliver,
            patch("scanner.integrations.service.time.sleep"),
        ):
            result = self.service.deliver_event("scan_failed", {})
        self.assertTrue(result["ok"])
        self.assertEqual(result["attempts"], 2)
        self.assertEqual(deliver.call_count, 2)

        with (
            patch.object(self.service, "_post_webhook_once", return_value=503) as deliver,
            patch("scanner.integrations.service.time.sleep"),
        ):
            result = self.service.deliver_event("scan_failed", {})
        self.assertFalse(result["ok"])
        self.assertEqual(result["attempts"], 3)
        self.assertEqual(deliver.call_count, 3)

    def test_webhook_rejects_unsafe_urls_and_private_dns(self):
        for url in (
            "http://hooks.example.com/path",
            "https://127.0.0.1/hook",
            "https://hooks.example.com/hook?token=secret",
            "https://user:pass@hooks.example.com/hook",
        ):
            with self.subTest(url=url), self.assertRaises(IntegrationInputError):
                self.service.configure_webhook(
                    url=url,
                    secret=self.secret,
                    events=["scan_completed"],
                )

        with patch(
            "scanner.integrations.service.socket.getaddrinfo",
            return_value=[(
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("127.0.0.1", 443),
            )],
        ):
            with self.assertRaisesRegex(IntegrationInputError, "non-public"):
                self.service._resolve_public_host("hooks.example.com", 443)

    def test_webhook_disconnect_clears_configuration_and_stops_delivery(self):
        self.service.configure_webhook(
            url="https://hooks.example.com/secprobe",
            secret=self.secret,
            events=["scan_completed"],
        )
        self.assertEqual(self.service.status()["webhook"]["status"], "configured")
        self.assertEqual(self.service.disconnect_webhook(), {"status": "disconnected"})
        self.assertEqual(self.service.status()["webhook"]["status"], "disconnected")
        with patch.object(self.service, "_post_webhook_once") as deliver:
            result = self.service.deliver_event("scan_completed", {})
        self.assertEqual(result["reason"], "disconnected")
        deliver.assert_not_called()

    def test_wrong_encryption_key_reports_configuration_required(self):
        with patch.object(
            self.service,
            "_github_get",
            return_value=self._response(200, {"login": "secprobe-test"}),
        ):
            self.service.connect_github(self.token)
        wrong_key_service = IntegrationService(
            self.database,
            encryption_key=Fernet.generate_key(),
        )
        status = wrong_key_service.status()
        self.assertEqual(status["github"]["status"], "configuration_required")

    def test_github_connection_persists_verified_identity_and_classifies_api_errors(self):
        with patch.object(
            self.service,
            "_github_get",
            return_value=self._response(200, {"login": "secprobe-test"}),
        ):
            result = self.service.connect_github(self.token, "tenant-a")
        self.assertEqual(result, {"status": "connected", "login": "secprobe-test"})
        self.assertEqual(self.service.status("tenant-a")["github"]["identity"], "secprobe-test")
        self.assertEqual(self.service.status("tenant-a")["github"]["status"], "connected")

        from scanner.integrations.service import GitHubIntegrationError

        cases = [
            (401, {}, "invalid_token"),
            (403, {"X-RateLimit-Remaining": "0"}, "rate_limited"),
            (429, {}, "rate_limited"),
            (403, {}, "insufficient_permissions"),
            (503, {}, "github_unavailable"),
        ]
        for status_code, headers, expected_code in cases:
            with self.subTest(status=status_code, code=expected_code), patch.object(
                self.service,
                "_github_get",
                return_value=self._response(status_code, headers=headers),
            ):
                with self.assertRaises(GitHubIntegrationError) as raised:
                    self.service.connect_github(self.token, "tenant-b")
                self.assertEqual(raised.exception.code, expected_code)
                self.assertNotIn(self.token, str(raised.exception))
                self.assertIsNone(self.service.github_token("tenant-b"))

    def test_tenant_credentials_and_webhooks_are_isolated(self):
        with patch.object(
            self.service,
            "_github_get",
            return_value=self._response(200, {"login": "tenant-a-user"}),
        ):
            self.service.connect_github(self.token, "tenant-a")
        self.assertEqual(self.service.github_token("tenant-a"), self.token)
        self.assertIsNone(self.service.github_token("tenant-b"))

        self.service.configure_webhook(
            url="https://hooks.example.com/tenant-a",
            secret=self.secret,
            events=["scan_completed"],
            tenant_id="tenant-a",
        )
        self.assertEqual(self.service.status("tenant-a")["webhook"]["status"], "configured")
        self.assertEqual(self.service.status("tenant-b")["webhook"]["status"], "disconnected")
        self.assertEqual(self.service.disconnect_webhook("tenant-b")["status"], "disconnected")
        self.assertEqual(self.service.status("tenant-a")["webhook"]["status"], "configured")

    def test_webhook_failed_delivery_updates_real_status(self):
        self.service.configure_webhook(
            url="https://hooks.example.com/secprobe",
            secret=self.secret,
            events=["scan_completed"],
        )
        with patch.object(self.service, "_post_webhook_once", return_value=503), patch(
            "scanner.integrations.service.time.sleep"
        ):
            result = self.service.deliver_event("test", {})
        self.assertEqual(result, {"ok": False, "attempts": 3, "status_code": 503})
        status = self.service.status()["webhook"]
        self.assertEqual(status["status"], "configured")
        self.assertEqual(status["last_delivery"]["status_code"], 503)
        self.assertFalse(status["last_delivery"]["ok"])

    def test_webhook_signature_matches_exact_request_body_and_redirect_is_not_followed(self):
        self.service.configure_webhook(
            url="https://hooks.example.com/secprobe",
            secret=self.secret,
            events=["scan_completed"],
        )
        captured = {}

        class Response:
            status = 302

            @staticmethod
            def read(_limit):
                return b""

        class Connection:
            def __init__(self, *_args):
                pass

            def request(self, method, path, *, body, headers):
                captured.update(method=method, path=path, body=body, headers=headers)

            @staticmethod
            def getresponse():
                return Response()

            @staticmethod
            def close():
                pass

        with (
            patch.object(self.service, "_resolve_public_host", return_value="93.184.216.34"),
            patch("scanner.integrations.service._PinnedHTTPSConnection", Connection),
        ):
            status = self.service._post_webhook_once(
                "https://hooks.example.com/secprobe",
                self.secret,
                {"event": "test"},
                2,
            )
        body = captured["body"]
        expected = "sha256=" + hmac.new(
            self.secret.encode(),
            body,
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(status, 302)
        self.assertEqual(captured["method"], "POST")
        self.assertEqual(captured["path"], "/secprobe")
        self.assertEqual(captured["headers"]["X-SecProbe-Signature"], expected)
        self.assertNotIn(self.secret.encode(), body)

    def test_hex_key_round_trip_and_malformed_key_failure(self):
        hex_key = "a1" * 32
        service = IntegrationService(
            Path(self.temp_dir.name) / "hex-round-trip.sqlite3",
            encryption_key=hex_key,
        )
        encrypted = service._encrypt("credential")
        self.assertEqual(service._decrypt(encrypted), "credential")
        malformed = IntegrationService(
            Path(self.temp_dir.name) / "invalid-key.sqlite3",
            encryption_key="not-a-valid-key",
        )
        with self.assertRaisesRegex(IntegrationConfigurationError, "valid Fernet key"):
            malformed._encrypt("credential")

    def test_legacy_singleton_credentials_migrate_without_changing_ciphertext(self):
        legacy_database = Path(self.temp_dir.name) / "legacy-integrations.sqlite3"
        encrypted_token = self.service._encrypt(self.token)
        with closing(sqlite3.connect(legacy_database)) as connection:
            connection.execute(
                """
                CREATE TABLE integrations (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    github_mode TEXT NOT NULL DEFAULT 'unset',
                    github_token_enc BLOB,
                    webhook_enabled INTEGER NOT NULL DEFAULT 0,
                    webhook_url_enc BLOB,
                    webhook_secret_enc BLOB,
                    webhook_events TEXT NOT NULL DEFAULT '[]',
                    webhook_timeout INTEGER NOT NULL DEFAULT 5,
                    webhook_retries INTEGER NOT NULL DEFAULT 2
                )
                """
            )
            connection.execute(
                "INSERT INTO integrations (id, github_mode, github_token_enc) VALUES (1, 'enabled', ?)",
                (encrypted_token,),
            )
            connection.commit()

        migrated = IntegrationService(
            legacy_database,
            encryption_key=self.service._encryption_key,
        )
        self.assertEqual(migrated.github_token("org_secprobe_hq"), self.token)
        self.assertEqual(migrated.github_token("other-tenant"), None)
        with closing(sqlite3.connect(legacy_database)) as connection:
            copied_ciphertext = connection.execute(
                "SELECT github_token_enc FROM integrations WHERE tenant_id = 'org_secprobe_hq'"
            ).fetchone()[0]
        self.assertEqual(copied_ciphertext, encrypted_token)

    def test_webhook_dns_mixed_public_and_private_answers_are_rejected(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.4", 443)),
        ]
        with patch("scanner.integrations.service.socket.getaddrinfo", return_value=records):
            with self.assertRaisesRegex(IntegrationInputError, "non-public"):
                self.service._resolve_public_host("hooks.example.com", 443)

    def test_scan_webhook_events_and_critical_gate_are_deterministic(self):
        with patch.object(self.service, "deliver_event", return_value={
            "ok": True,
            "attempts": 1,
            "status_code": 204,
        }) as deliver:
            self.service.dispatch_scan_events({
                "scan_id": "scan-1",
                "status": "completed",
                "target": "https://example.test",
                "findings": [
                    {"severity": "CRITICAL"},
                    {"severity": "HIGH"},
                ],
                "total_vulnerabilities": 2,
            })
        events = [call.args[0] for call in deliver.call_args_list]
        self.assertEqual(
            events,
            ["scan_completed", "critical_finding", "security_gate_failed"],
        )
        gate = deliver.call_args_list[-1].args[1]["scan"]
        self.assertEqual(gate["security_gate"], "failed")
        self.assertEqual(gate["critical_finding_count"], 1)
        self.assertNotIn("target", deliver.call_args_list[-1].args[1]["scan"])


class IntegrationAPITests(unittest.TestCase):
    def test_integration_routes_require_explicit_auth_when_enterprise_auth_is_disabled(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            service = IntegrationService(
                Path(temp_dir) / "integrations.sqlite3",
                encryption_key=Fernet.generate_key(),
            )
            with (
                patch.dict(os.environ, {
                    "secprobe_ENTERPRISE_AUTH": "false",
                    "SECPROBE_ENVIRONMENT": "development",
                    "SECPROBE_ENABLE_DEV_INTEGRATION_AUTH": "true",
                    "SECPROBE_DEV_INTEGRATION_ADMIN_KEY": "local-integration-admin-key-123456",
                    "SECPROBE_DEV_INTEGRATION_TENANT_ID": "local-tenant",
                    "SCANNER_HOST": "127.0.0.1",
                }),
                patch.object(api_server, "integration_service", service),
            ):
                client = api_server.app.test_client()
                self.assertEqual(client.get("/api/integrations/status").status_code, 401)
                self.assertEqual(
                    client.get(
                        "/api/integrations/status",
                        headers={"X-API-KEY": "wrong-local-key"},
                    ).status_code,
                    401,
                )
                self.assertEqual(
                    client.get(
                        "/api/integrations/status",
                        headers={"X-API-KEY": "local-integration-admin-key-123456"},
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    service.status("local-tenant")["github"]["status"],
                    "disconnected",
                )

    def test_local_integration_auth_cannot_be_enabled_in_production_or_on_public_bind(self):
        from scanner.security.enterprise_auth import require_integration_admin

        @require_integration_admin
        def protected_view():
            return "allowed"

        with api_server.app.test_request_context(
            "/",
            headers={"X-API-KEY": "local-integration-admin-key-123456"},
        ):
            with patch.dict(os.environ, {
                "secprobe_ENTERPRISE_AUTH": "false",
                "SECPROBE_ENVIRONMENT": "production",
                "SECPROBE_ENABLE_DEV_INTEGRATION_AUTH": "true",
                "SECPROBE_DEV_INTEGRATION_ADMIN_KEY": "local-integration-admin-key-123456",
                "SCANNER_HOST": "127.0.0.1",
            }):
                response, status = protected_view()
                self.assertEqual(status, 503)
        with api_server.app.test_request_context(
            "/",
            headers={"X-API-KEY": "local-integration-admin-key-123456"},
        ):
            with patch.dict(os.environ, {
                "secprobe_ENTERPRISE_AUTH": "false",
                "SECPROBE_ENVIRONMENT": "development",
                "SECPROBE_ENABLE_DEV_INTEGRATION_AUTH": "true",
                "SECPROBE_DEV_INTEGRATION_ADMIN_KEY": "local-integration-admin-key-123456",
                "SCANNER_HOST": "0.0.0.0",
            }):
                response, status = protected_view()
                self.assertEqual(status, 503)

    def test_integration_configuration_is_admin_only_and_status_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            service = IntegrationService(
                Path(temp_dir) / "integrations.sqlite3",
                encryption_key=Fernet.generate_key(),
            )
            service.configure_webhook(
                url="https://hooks.example.com/private-endpoint",
                secret="status-test-secret",
                events=["scan_completed"],
            )
            with (
                patch.dict(os.environ, {
                    "secprobe_ENTERPRISE_AUTH": "true",
                    "secprobe_API_KEYS": "phase5-admin,phase5-scanner,phase5-other-admin",
                }),
                patch.dict(enterprise_auth.API_KEYS, {
                    "phase5-admin": {
                        "role": "admin",
                        "tenant_id": "test-tenant",
                        "org": "Test",
                    },
                    "phase5-scanner": {
                        "role": "scanner",
                        "tenant_id": "test-tenant",
                        "org": "Test",
                    },
                    "phase5-other-admin": {
                        "role": "admin",
                        "tenant_id": "other-tenant",
                        "org": "Other",
                    },
                }),
                patch.object(api_server, "integration_service", service),
            ):
                client = api_server.app.test_client()
                protected_routes = [
                    ("GET", "/api/integrations/status"),
                    ("POST", "/api/integrations/github/connect"),
                    ("DELETE", "/api/integrations/github/connect"),
                    ("POST", "/api/integrations/github/test"),
                    ("GET", "/api/integrations/github/repository?repository=acme/service"),
                    ("POST", "/api/integrations/webhook/connect"),
                    ("DELETE", "/api/integrations/webhook/connect"),
                    ("POST", "/api/integrations/webhook/test"),
                ]
                for method, path in protected_routes:
                    with self.subTest(method=method, path=path):
                        self.assertEqual(
                            client.open(path, method=method).status_code,
                            401,
                        )
                scanner_response = client.get(
                    "/api/integrations/status",
                    headers={"X-API-KEY": "phase5-scanner"},
                )
                self.assertEqual(scanner_response.status_code, 403)
                admin_response = client.get(
                    "/api/integrations/status",
                    headers={"X-API-KEY": "phase5-admin"},
                )
                self.assertEqual(admin_response.status_code, 200)
                self.assertNotIn("status-test-secret", admin_response.get_data(as_text=True))
                self.assertNotIn("private-endpoint", admin_response.get_data(as_text=True))
                other_tenant_response = client.get(
                    "/api/integrations/status",
                    headers={"X-API-KEY": "phase5-other-admin"},
                )
                self.assertEqual(other_tenant_response.status_code, 200)
                self.assertEqual(
                    other_tenant_response.json["webhook"]["status"],
                    "disconnected",
                )
                self.assertEqual(
                    client.post(
                        "/api/integrations/webhook/connect",
                        json={
                            "url": "https://hooks.example.com/private-endpoint",
                            "secret": "unauthorized-secret",
                            "events": ["scan_completed"],
                        },
                        headers={"X-API-KEY": "phase5-scanner"},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.post(
                        "/api/integrations/webhook/test",
                        headers={"X-API-KEY": "phase5-scanner"},
                    ).status_code,
                    403,
                )
                token = "ghp_api_test_secret_value"
                with patch.object(
                    service,
                    "_github_get",
                    return_value=SimpleNamespace(
                        status_code=200,
                        json=lambda: {"login": "verified-test-user"},
                        headers={},
                    ),
                ):
                    connect_response = client.post(
                        "/api/integrations/github/connect",
                        json={"token": token},
                        headers={"X-API-KEY": "phase5-admin"},
                    )
                self.assertEqual(connect_response.status_code, 200)
                self.assertEqual(connect_response.json["login"], "verified-test-user")
                self.assertNotIn(token, connect_response.get_data(as_text=True))
                self.assertEqual(
                    client.get(
                        "/api/integrations/status",
                        headers={"X-API-KEY": "phase5-other-admin"},
                    ).json["github"]["status"],
                    "disconnected",
                )
                with patch.dict(os.environ, {"SECPROBE_ENVIRONMENT": "production"}):
                    insecure_connect = client.post(
                        "/api/integrations/github/connect",
                        json={"token": token},
                        headers={"X-API-KEY": "phase5-admin"},
                    )
                self.assertEqual(insecure_connect.status_code, 400)
                self.assertIn("HTTPS", insecure_connect.json["error"])
                with patch.object(
                    service,
                    "_github_get",
                    side_effect=requests.Timeout(token),
                ):
                    with self.assertLogs(api_server.app.logger, level="WARNING") as log_output:
                        timeout_response = client.post(
                            "/api/integrations/github/connect",
                            json={"token": token},
                            headers={"X-API-KEY": "phase5-admin"},
                        )
                self.assertEqual(timeout_response.status_code, 502)
                self.assertNotIn(token, timeout_response.get_data(as_text=True))
                self.assertNotIn(token, "\n".join(log_output.output))
                service.configure_webhook(
                    url="https://hooks.example.com/api-test",
                    secret="api-webhook-secret",
                    events=["scan_completed"],
                    tenant_id="test-tenant",
                )
                with patch.object(service, "_post_webhook_once", return_value=202):
                    webhook_test = client.post(
                        "/api/integrations/webhook/test",
                        headers={"X-API-KEY": "phase5-admin"},
                    )
                self.assertEqual(webhook_test.status_code, 200)
                self.assertEqual(webhook_test.json["http_status"], 202)
                self.assertEqual(
                    client.get(
                        "/api/integrations/status",
                        headers={"X-API-KEY": "phase5-admin"},
                    ).json["webhook"]["last_delivery"]["status_code"],
                    202,
                )


if __name__ == "__main__":
    unittest.main()
