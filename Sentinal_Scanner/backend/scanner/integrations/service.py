"""Encrypted GitHub and generic webhook integrations."""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import ssl
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
from cryptography.fernet import Fernet, InvalidToken


logger = logging.getLogger(__name__)
WEBHOOK_EVENTS = frozenset({
    "scan_completed",
    "scan_failed",
    "critical_finding",
    "security_gate_failed",
})
MAX_WEBHOOK_RETRIES = 3
MAX_WEBHOOK_TIMEOUT = 10
_GITHUB_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_GITHUB_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}")


class IntegrationConfigurationError(RuntimeError):
    """An integration cannot be stored or decrypted with current configuration."""


class IntegrationInputError(ValueError):
    """Integration configuration or lookup input is invalid."""


class GitHubIntegrationError(IntegrationInputError):
    """A GitHub API failure safe to expose to an authenticated administrator."""

    def __init__(self, message: str, *, status_code: int = 502, code: str = "github_error"):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, port: int, ip_address: str, timeout: int):
        super().__init__(
            hostname,
            port=port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        self._pinned_ip_address = ip_address

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._pinned_ip_address, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(
            raw_socket,
            server_hostname=self.host,
        )


class IntegrationService:
    """Stores credentials encrypted at rest and performs bounded remote requests."""

    def __init__(
        self,
        database_path: str | Path | None = None,
        encryption_key: str | bytes | None = None,
    ):
        self.database_path = Path(
            database_path
            or os.environ.get("SECPROBE_INTEGRATIONS_DB")
            or Path(__file__).resolve().parents[2] / "reports" / "integrations.sqlite3"
        ).expanduser()
        self._encryption_key = encryption_key
        self._db_lock = threading.RLock()

    def _fernet(self) -> Fernet:
        key = self._encryption_key
        if key is None:
            key = os.environ.get("SECPROBE_INTEGRATION_ENCRYPTION_KEY")
        if isinstance(key, str):
            try:
                key = key.encode("ascii", errors="strict")
            except UnicodeEncodeError as exc:
                raise IntegrationConfigurationError(
                    "SECPROBE_INTEGRATION_ENCRYPTION_KEY must be a valid Fernet key."
                ) from exc
            if re.fullmatch(rb"[0-9a-fA-F]{64}", key):
                key = base64.urlsafe_b64encode(bytes.fromhex(key.decode("ascii")))
        if not key:
            raise IntegrationConfigurationError(
                "Set SECPROBE_INTEGRATION_ENCRYPTION_KEY before saving integration credentials."
            )
        try:
            return Fernet(key)
        except (TypeError, ValueError) as exc:
            raise IntegrationConfigurationError(
                "SECPROBE_INTEGRATION_ENCRYPTION_KEY must be a valid Fernet key."
            ) from exc

    def _connect_db(self) -> sqlite3.Connection:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(str(self.database_path), timeout=5)
        connection.row_factory = sqlite3.Row
        columns = connection.execute(
            "PRAGMA table_info(integrations)"
        ).fetchall()
        if not columns:
            self._create_integrations_table(connection)
        elif "tenant_id" not in {column["name"] for column in columns}:
            connection.execute("ALTER TABLE integrations RENAME TO integrations_legacy")
            self._create_integrations_table(connection)
            legacy_columns = {
                column["name"]
                for column in connection.execute(
                    "PRAGMA table_info(integrations_legacy)"
                ).fetchall()
            }
            if "id" in legacy_columns:
                legacy = connection.execute(
                    "SELECT * FROM integrations_legacy WHERE id = 1"
                ).fetchone()
                if legacy:
                    fields = (
                        "github_mode", "github_token_enc", "github_identity",
                        "webhook_enabled", "webhook_url_enc", "webhook_secret_enc",
                        "webhook_events", "webhook_timeout", "webhook_retries",
                        "webhook_last_delivery",
                    )
                    values = {
                        "github_mode": legacy["github_mode"],
                        "github_token_enc": legacy["github_token_enc"],
                        "github_identity": (
                            legacy["github_identity"]
                            if "github_identity" in legacy_columns else None
                        ),
                        "webhook_enabled": legacy["webhook_enabled"],
                        "webhook_url_enc": legacy["webhook_url_enc"],
                        "webhook_secret_enc": legacy["webhook_secret_enc"],
                        "webhook_events": legacy["webhook_events"],
                        "webhook_timeout": legacy["webhook_timeout"],
                        "webhook_retries": legacy["webhook_retries"],
                        "webhook_last_delivery": (
                            legacy["webhook_last_delivery"]
                            if "webhook_last_delivery" in legacy_columns else None
                        ),
                    }
                    connection.execute(
                        f"INSERT INTO integrations (tenant_id, {', '.join(fields)}) "
                        f"VALUES (?, {', '.join('?' for _ in fields)})",
                        ("org_secprobe_hq", *(values[field] for field in fields)),
                    )
            connection.execute("DROP TABLE integrations_legacy")
        connection.commit()
        return connection

    @staticmethod
    def _create_integrations_table(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE integrations (
                tenant_id TEXT PRIMARY KEY,
                github_mode TEXT NOT NULL DEFAULT 'unset',
                github_token_enc BLOB,
                github_identity TEXT,
                webhook_enabled INTEGER NOT NULL DEFAULT 0,
                webhook_url_enc BLOB,
                webhook_secret_enc BLOB,
                webhook_events TEXT NOT NULL DEFAULT '[]',
                webhook_timeout INTEGER NOT NULL DEFAULT 5,
                webhook_retries INTEGER NOT NULL DEFAULT 2,
                webhook_last_delivery TEXT
            )
            """
        )

    @staticmethod
    def _tenant(tenant_id: str | None) -> str:
        value = tenant_id or "org_secprobe_hq"
        if not isinstance(value, str) or not value or len(value) > 255:
            raise IntegrationInputError("Integration tenant is invalid.")
        if any(ord(char) < 32 for char in value):
            raise IntegrationInputError("Integration tenant is invalid.")
        return value

    def _row(self, tenant_id: str | None = None) -> sqlite3.Row:
        tenant = self._tenant(tenant_id)
        with self._db_lock:
            connection = self._connect_db()
            try:
                connection.execute(
                    "INSERT OR IGNORE INTO integrations (tenant_id) VALUES (?)",
                    (tenant,),
                )
                row = connection.execute(
                    "SELECT * FROM integrations WHERE tenant_id = ?",
                    (tenant,),
                ).fetchone()
                connection.commit()
            finally:
                connection.close()
        if row is None:
            raise IntegrationConfigurationError(
                "Integration configuration could not be loaded."
            )
        return row

    def _encrypt(self, value: str) -> bytes:
        return self._fernet().encrypt(value.encode("utf-8"))

    def _decrypt(self, value: bytes | None) -> str | None:
        if not value:
            return None
        try:
            return self._fernet().decrypt(bytes(value)).decode("utf-8")
        except InvalidToken as exc:
            raise IntegrationConfigurationError(
                "Integration credentials cannot be decrypted; verify the encryption key."
            ) from exc

    @staticmethod
    def _credential(value: Any, label: str) -> str:
        if not isinstance(value, str):
            raise IntegrationInputError(f"{label} is required.")
        value = value.strip()
        if not value or len(value) > 8192 or any(ord(char) < 32 for char in value):
            raise IntegrationInputError(f"{label} is invalid.")
        return value

    @staticmethod
    def _configured_environment_token() -> str | None:
        token = os.environ.get("SECPROBE_GITHUB_TOKEN", "").strip()
        return token or None

    def status(self, tenant_id: str | None = None) -> dict[str, Any]:
        row = self._row(tenant_id)
        key_configured = self._has_encryption_key()
        github_mode = row["github_mode"]
        github_configuration_required = False
        if github_mode == "enabled":
            try:
                token_available = bool(self._decrypt(row["github_token_enc"]))
            except IntegrationConfigurationError:
                token_available = False
                github_configuration_required = True
        else:
            token_available = (
                github_mode != "disabled"
                and bool(self._configured_environment_token())
            )
            github_configuration_required = (
                not token_available and not key_configured and github_mode == "unset"
            )
        github_connected = token_available and bool(row["github_identity"])
        webhook_connected = bool(row["webhook_enabled"])
        webhook_configuration_required = False
        if webhook_connected:
            try:
                webhook_connected = bool(
                    self._decrypt(row["webhook_url_enc"])
                    and self._decrypt(row["webhook_secret_enc"])
                )
            except IntegrationConfigurationError:
                webhook_connected = False
                webhook_configuration_required = True
        return {
            "encryption_configured": key_configured,
            "github": {
                "status": "connected" if github_connected else (
                    "configuration_required" if github_configuration_required
                    else "configured" if token_available
                    else "disconnected"
                ),
                "credential_source": (
                    "encrypted_store" if github_mode == "enabled" and github_connected
                    else "server_environment" if github_connected
                    else None
                ),
                "identity": row["github_identity"] if github_connected else None,
            },
            "webhook": {
                "status": (
                    "connected"
                    if webhook_connected and self._last_delivery_succeeded(
                        row["webhook_last_delivery"]
                    )
                    else "configured" if webhook_connected else "disconnected"
                ),
                "configuration_required": webhook_configuration_required,
                "events": json.loads(row["webhook_events"]),
                "timeout_seconds": row["webhook_timeout"],
                "retries": row["webhook_retries"],
                "last_delivery": self._delivery_summary(row["webhook_last_delivery"]),
            },
        }

    @staticmethod
    def _delivery_summary(value: str | None) -> dict[str, Any] | None:
        if not value:
            return None
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return None
        if not isinstance(parsed, dict):
            return None
        return {
            "ok": bool(parsed.get("ok")),
            "status_code": parsed.get("status_code"),
            "attempts": int(parsed.get("attempts") or 0),
            "event": str(parsed.get("event") or ""),
            "timestamp": str(parsed.get("timestamp") or ""),
        }

    @classmethod
    def _last_delivery_succeeded(cls, value: str | None) -> bool:
        result = cls._delivery_summary(value)
        return bool(result and result["ok"])

    def _has_encryption_key(self) -> bool:
        try:
            self._fernet()
            return True
        except IntegrationConfigurationError:
            return False

    def github_token(self, tenant_id: str | None = None) -> str | None:
        row = self._row(tenant_id)
        if row["github_mode"] == "disabled":
            return None
        if row["github_mode"] == "enabled":
            token = self._decrypt(row["github_token_enc"])
            if not token:
                raise IntegrationConfigurationError(
                    "GitHub is marked connected but no encrypted credential is available."
                )
            return token
        return self._configured_environment_token()

    @staticmethod
    def _github_get(path: str, token: str) -> requests.Response:
        return requests.get(
            f"https://api.github.com{path}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "SecProbe-A",
            },
            timeout=10,
            allow_redirects=False,
        )

    @staticmethod
    def _github_error(response: requests.Response, *, operation: str) -> GitHubIntegrationError:
        status = response.status_code
        if status == 401:
            return GitHubIntegrationError(
                "GitHub rejected the token. Check that it is active and has not expired.",
                status_code=401,
                code="invalid_token",
            )
        if status == 429 or (
            status == 403 and response.headers.get("X-RateLimit-Remaining") == "0"
        ):
            return GitHubIntegrationError(
                "GitHub API rate limit reached. Wait for the limit to reset and try again.",
                status_code=429,
                code="rate_limited",
            )
        if status == 403:
            return GitHubIntegrationError(
                "GitHub denied this operation. Verify the token has the minimum required account or repository permissions.",
                status_code=403,
                code="insufficient_permissions",
            )
        if status == 404:
            return GitHubIntegrationError(
                "The GitHub repository was not found or is not accessible to this token.",
                status_code=404,
                code="not_found",
            )
        if status >= 500:
            return GitHubIntegrationError(
                "GitHub is temporarily unavailable. Try again later.",
                status_code=502,
                code="github_unavailable",
            )
        return GitHubIntegrationError(
            f"GitHub {operation} failed with HTTP {status}.",
            status_code=502,
            code="github_error",
        )

    def connect_github(self, token_value: Any, tenant_id: str | None = None) -> dict[str, str]:
        token = self._credential(token_value, "GitHub token")
        fernet = self._fernet()
        response = self._github_get("/user", token)
        if response.status_code != 200:
            raise self._github_error(response, operation="authentication")
        try:
            user = response.json()
            login = user.get("login") if isinstance(user, dict) else None
        except (ValueError, TypeError):
            login = None
        if not isinstance(login, str) or not login.strip():
            raise GitHubIntegrationError(
                "GitHub did not return an authenticated account identity.",
                code="invalid_response",
            )
        encrypted_token = fernet.encrypt(token.encode("utf-8"))
        tenant = self._tenant(tenant_id)
        with self._db_lock, closing(self._connect_db()) as connection:
            connection.execute(
                "INSERT OR IGNORE INTO integrations (tenant_id) VALUES (?)",
                (tenant,),
            )
            connection.execute(
                """
                UPDATE integrations SET github_mode = 'enabled',
                    github_token_enc = ?, github_identity = ?
                WHERE tenant_id = ?
                """,
                (encrypted_token, login.strip(), tenant),
            )
            connection.commit()
        return {"status": "connected", "login": login.strip()}

    def disconnect_github(self, tenant_id: str | None = None) -> dict[str, str]:
        tenant = self._tenant(tenant_id)
        with self._db_lock, closing(self._connect_db()) as connection:
            connection.execute(
                """
                UPDATE integrations SET github_mode = 'disabled',
                    github_token_enc = NULL, github_identity = NULL
                WHERE tenant_id = ?
                """,
                (tenant,),
            )
            connection.commit()
        return {"status": "disconnected"}

    def test_github(self, tenant_id: str | None = None) -> dict[str, Any]:
        token = self.github_token(tenant_id)
        if not token:
            raise IntegrationConfigurationError("GitHub is not connected.")
        response = self._github_get("/user", token)
        if response.status_code != 200:
            raise self._github_error(response, operation="authentication")
        try:
            user = response.json()
        except (ValueError, TypeError) as exc:
            raise GitHubIntegrationError(
                "GitHub returned an invalid account response.",
                code="invalid_response",
            ) from exc
        login = user.get("login") if isinstance(user, dict) else None
        if not isinstance(login, str) or not login.strip():
            raise GitHubIntegrationError(
                "GitHub did not return an authenticated account identity.",
                code="invalid_response",
            )
        row = self._row(tenant_id)
        tenant = self._tenant(tenant_id)
        with self._db_lock, closing(self._connect_db()) as connection:
            connection.execute(
                "UPDATE integrations SET github_identity = ? WHERE tenant_id = ?",
                (login.strip(), tenant),
            )
            connection.commit()
        return {
            "status": "connected",
            "login": login.strip(),
        }

    def github_repository(
        self,
        repository: str,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(repository, str) or len(repository) > 200:
            raise IntegrationInputError("Enter a valid owner/repository value.")
        parts = repository.strip().split("/")
        if (
            len(parts) != 2
            or not _GITHUB_NAME.fullmatch(parts[0])
            or not _GITHUB_REPO.fullmatch(parts[1])
            or parts[1] in {".", ".."}
        ):
            raise IntegrationInputError("Enter a valid owner/repository value.")
        token = self.github_token(tenant_id)
        if not token:
            raise IntegrationConfigurationError("Connect GitHub before looking up repositories.")
        path = f"/repos/{parts[0]}/{parts[1]}"
        metadata_response = self._github_get(path, token)
        if metadata_response.status_code != 200:
            raise self._github_error(metadata_response, operation="repository lookup")
        commits_response = self._github_get(f"{path}/commits?per_page=10", token)
        if commits_response.status_code != 200:
            raise self._github_error(commits_response, operation="commit lookup")
        try:
            metadata = metadata_response.json()
            commits = commits_response.json()
        except (ValueError, TypeError) as exc:
            raise GitHubIntegrationError(
                "GitHub returned an invalid repository response.",
                code="invalid_response",
            ) from exc
        if not isinstance(metadata, dict) or not isinstance(commits, list):
            raise GitHubIntegrationError(
                "GitHub returned an invalid repository response.",
                code="invalid_response",
            )
        return {
            "repository": {
                "full_name": str(metadata.get("full_name") or ""),
                "description": str(metadata.get("description") or ""),
                "default_branch": str(metadata.get("default_branch") or ""),
                "private": bool(metadata.get("private")),
                "html_url": str(metadata.get("html_url") or ""),
                "updated_at": str(metadata.get("updated_at") or ""),
            },
            "commits": [
                {
                    "sha": str(item.get("sha") or ""),
                    "message": str(
                        ((item.get("commit") or {}).get("message") or "")
                    ).splitlines()[0][:200],
                    "author": str(
                        (((item.get("commit") or {}).get("author") or {}).get("name") or "")
                    ),
                    "date": str(
                        (((item.get("commit") or {}).get("author") or {}).get("date") or "")
                    ),
                    "url": str(item.get("html_url") or ""),
                }
                for item in commits[:10]
                if isinstance(item, dict)
            ],
        }

    @staticmethod
    def _validate_webhook_url(value: Any) -> tuple[str, str, int, str]:
        if not isinstance(value, str) or len(value) > 2048:
            raise IntegrationInputError("Webhook URL must be a valid HTTPS URL.")
        parsed = urlsplit(value.strip())
        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise IntegrationInputError("Webhook URL has an invalid port.") from exc
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or port != 443
            or any(ord(char) < 32 for char in value)
        ):
            raise IntegrationInputError(
                "Webhook URL must use HTTPS on port 443 and cannot contain credentials, query strings, or fragments."
            )
        hostname = parsed.hostname.rstrip(".").lower()
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            pass
        else:
            raise IntegrationInputError("Webhook URL must use a public DNS hostname.")
        path = parsed.path or "/"
        return f"https://{hostname}{path}", hostname, port, path

    def configure_webhook(
        self,
        *,
        url: Any,
        secret: Any,
        events: Any,
        timeout_seconds: Any = 5,
        retries: Any = 2,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        normalized_url, _, _, _ = self._validate_webhook_url(url)
        secret_value = self._credential(secret, "Webhook signing secret")
        if not isinstance(events, list) or not events:
            raise IntegrationInputError("Select at least one webhook event.")
        if any(not isinstance(event, str) or event not in WEBHOOK_EVENTS for event in events):
            raise IntegrationInputError("Webhook event selection contains an unsupported event.")
        selected_events = sorted(set(events))
        try:
            timeout = int(timeout_seconds)
            retry_count = int(retries)
        except (TypeError, ValueError) as exc:
            raise IntegrationInputError("Webhook timeout and retries must be whole numbers.") from exc
        if not 1 <= timeout <= MAX_WEBHOOK_TIMEOUT:
            raise IntegrationInputError("Webhook timeout must be between 1 and 10 seconds.")
        if not 0 <= retry_count < MAX_WEBHOOK_RETRIES:
            raise IntegrationInputError("Webhook retries must be between 0 and 2.")
        encrypted_url = self._encrypt(normalized_url)
        encrypted_secret = self._encrypt(secret_value)
        tenant = self._tenant(tenant_id)
        with self._db_lock, closing(self._connect_db()) as connection:
            connection.execute(
                "INSERT OR IGNORE INTO integrations (tenant_id) VALUES (?)",
                (tenant,),
            )
            connection.execute(
                """
                UPDATE integrations SET webhook_enabled = 1, webhook_url_enc = ?,
                    webhook_secret_enc = ?, webhook_events = ?,
                    webhook_timeout = ?, webhook_retries = ?,
                    webhook_last_delivery = NULL
                WHERE tenant_id = ?
                """,
                (
                    encrypted_url,
                    encrypted_secret,
                    json.dumps(selected_events),
                    timeout,
                    retry_count,
                    tenant,
                ),
            )
            connection.commit()
        return {
            "status": "configured",
            "events": selected_events,
            "timeout_seconds": timeout,
            "retries": retry_count,
        }

    def disconnect_webhook(self, tenant_id: str | None = None) -> dict[str, str]:
        tenant = self._tenant(tenant_id)
        with self._db_lock, closing(self._connect_db()) as connection:
            connection.execute(
                """
                UPDATE integrations SET webhook_enabled = 0, webhook_url_enc = NULL,
                    webhook_secret_enc = NULL, webhook_events = '[]',
                    webhook_last_delivery = NULL
                WHERE tenant_id = ?
                """,
                (tenant,),
            )
            connection.commit()
        return {"status": "disconnected"}

    @staticmethod
    def _resolve_public_host(hostname: str, port: int) -> str:
        try:
            addresses = {
                item[4][0]
                for item in socket.getaddrinfo(
                    hostname,
                    port,
                    type=socket.SOCK_STREAM,
                )
            }
        except OSError as exc:
            raise IntegrationInputError("Webhook hostname could not be resolved.") from exc
        if not addresses:
            raise IntegrationInputError("Webhook hostname resolved to no addresses.")
        parsed_addresses = []
        try:
            parsed_addresses = [ipaddress.ip_address(address) for address in addresses]
        except ValueError as exc:
            raise IntegrationInputError("Webhook hostname returned an invalid address.") from exc
        if any(not address.is_global for address in parsed_addresses):
            raise IntegrationInputError(
                "Webhook delivery is blocked because its hostname resolves to a non-public address."
            )
        return sorted(addresses)[0]

    def _post_webhook_once(
        self,
        url: str,
        secret: str,
        payload: dict[str, Any],
        timeout: int,
    ) -> int:
        _, hostname, port, path = self._validate_webhook_url(url)
        destination_ip = self._resolve_public_host(hostname, port)
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        signature = hmac.new(
            secret.encode("utf-8"),
            body,
            hashlib.sha256,
        ).hexdigest()
        connection = _PinnedHTTPSConnection(hostname, port, destination_ip, timeout)
        try:
            connection.request(
                "POST",
                path,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "SecProbe-A-Webhook/1",
                    "X-SecProbe-Signature": f"sha256={signature}",
                },
            )
            response = connection.getresponse()
            response.read(64 * 1024)
            return response.status
        finally:
            connection.close()

    def _save_webhook_delivery(
        self,
        tenant_id: str | None,
        event: str,
        result: dict[str, Any],
    ) -> None:
        tenant = self._tenant(tenant_id)
        record = {
            "ok": bool(result.get("ok")),
            "status_code": result.get("status_code"),
            "attempts": int(result.get("attempts") or 0),
            "event": event,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        with self._db_lock, closing(self._connect_db()) as connection:
            connection.execute(
                "INSERT OR IGNORE INTO integrations (tenant_id) VALUES (?)",
                (tenant,),
            )
            connection.execute(
                "UPDATE integrations SET webhook_last_delivery = ? WHERE tenant_id = ?",
                (json.dumps(record), tenant),
            )
            connection.commit()

    def deliver_event(
        self,
        event: str,
        payload: dict[str, Any],
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        if event not in WEBHOOK_EVENTS and event != "test":
            raise IntegrationInputError("Unsupported webhook event.")
        row = self._row(tenant_id)
        if not row["webhook_enabled"]:
            return {"ok": False, "attempts": 0, "reason": "disconnected"}
        events = json.loads(row["webhook_events"])
        if event != "test" and event not in events:
            return {"ok": False, "attempts": 0, "reason": "event_not_selected"}
        url = self._decrypt(row["webhook_url_enc"])
        secret = self._decrypt(row["webhook_secret_enc"])
        if not url or not secret:
            raise IntegrationConfigurationError(
                "Webhook is enabled but its encrypted configuration is incomplete."
            )
        timeout = min(MAX_WEBHOOK_TIMEOUT, max(1, int(row["webhook_timeout"])))
        max_attempts = min(MAX_WEBHOOK_RETRIES, max(1, int(row["webhook_retries"]) + 1))
        event_payload = {
            "event": event,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **payload,
        }
        for attempt in range(1, max_attempts + 1):
            try:
                status_code = self._post_webhook_once(
                    url,
                    secret,
                    event_payload,
                    timeout,
                )
            except IntegrationInputError:
                self._save_webhook_delivery(
                    tenant_id,
                    event,
                    {"ok": False, "attempts": attempt, "status_code": None},
                )
                raise
            except (OSError, http.client.HTTPException, ssl.SSLError):
                if attempt < max_attempts:
                    time.sleep(0.2 * attempt)
                    continue
                result = {"ok": False, "attempts": attempt, "status_code": None}
                self._save_webhook_delivery(tenant_id, event, result)
                return result
            if 200 <= status_code < 300:
                result = {"ok": True, "attempts": attempt, "status_code": status_code}
                self._save_webhook_delivery(tenant_id, event, result)
                return result
            if status_code not in {408, 425, 429} and status_code < 500:
                result = {"ok": False, "attempts": attempt, "status_code": status_code}
                self._save_webhook_delivery(tenant_id, event, result)
                return result
            if attempt < max_attempts:
                time.sleep(0.2 * attempt)
        result = {"ok": False, "attempts": max_attempts, "status_code": status_code}
        self._save_webhook_delivery(tenant_id, event, result)
        return result

    def dispatch_scan_events(self, scan: dict[str, Any]) -> None:
        status = str(scan.get("status") or "").lower()
        findings = scan.get("canonical_findings") or scan.get("findings") or []
        finding_count = int(scan.get("total_vulnerabilities") or len(findings))
        critical_count = sum(
            1
            for finding in findings
            if isinstance(finding, dict)
            and str(finding.get("severity") or "").upper() == "CRITICAL"
        )
        event_names = []
        if status == "completed":
            event_names.append("scan_completed")
            if critical_count:
                event_names.extend(("critical_finding", "security_gate_failed"))
        elif status == "failed":
            event_names.append("scan_failed")
        else:
            return
        payload = {
            "scan": {
                "scan_id": str(scan.get("scan_id") or ""),
                "status": status,
                "finding_count": finding_count,
                "critical_finding_count": critical_count,
                "security_gate": (
                    "failed" if critical_count else "passed"
                ) if status == "completed" else "not_assessed",
            }
        }
        for event in event_names:
            result = self.deliver_event(event, payload, scan.get("tenant_id"))
            if not result["ok"] and result["attempts"]:
                logger.warning(
                    "Webhook delivery failed for event %s after %s attempt(s), status %s.",
                    event,
                    result["attempts"],
                    result.get("status_code") or "unavailable",
                )


def dispatch_scan_events_async(service: IntegrationService, scan: dict[str, Any]) -> None:
    def run() -> None:
        try:
            service.dispatch_scan_events(dict(scan))
        except (
            IntegrationConfigurationError,
            IntegrationInputError,
            sqlite3.Error,
            OSError,
        ) as exc:
            logger.warning(
                "Webhook scan event dispatch unavailable (%s).",
                type(exc).__name__,
            )

    thread = threading.Thread(
        target=run,
        name="secprobe-webhook-delivery",
        daemon=True,
    )
    thread.start()
