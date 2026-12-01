from __future__ import annotations

import asyncio
import os
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from _async_support import run_coroutine_sync

import socketio
from werkzeug.serving import make_server

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server


class SocketIOTransportIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(
            os.environ,
            {
                "SECPROBE_ENTERPRISE_AUTH": "true",
                "SECPROBE_API_KEYS": "transport-a-key,transport-b-key",
            },
        )
        self.environment.start()
        self.key_contexts = patch.dict(
            "scanner.security.enterprise_auth.API_KEYS",
            {
                "transport-a-key": {
                    "role": "scanner",
                    "tenant_id": "transport-a",
                    "org": "Transport A",
                },
                "transport-b-key": {
                    "role": "scanner",
                    "tenant_id": "transport-b",
                    "org": "Transport B",
                },
            },
        )
        self.key_contexts.start()

        self.server = make_server(
            "127.0.0.1",
            0,
            api_server.application,
            threaded=True,
        )
        self.server_thread = threading.Thread(
            target=self.server.serve_forever,
            daemon=True,
        )
        self.server_thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.clients: list[socketio.AsyncClient] = []

    def tearDown(self):
        self.key_contexts.stop()
        self.environment.stop()

    async def cleanup_async_resources(self):
        for client in self.clients:
            if client.connected:
                await client.disconnect()
        await asyncio.to_thread(self.server.shutdown)
        self.server.server_close()
        self.server_thread.join(timeout=5)

    async def run_with_cleanup(self, test_coroutine):
        try:
            await test_coroutine
        finally:
            await self.cleanup_async_resources()

    def new_client(self) -> socketio.AsyncClient:
        client = socketio.AsyncClient(
            reconnection=False,
            logger=False,
            engineio_logger=False,
        )
        self.clients.append(client)
        return client

    async def connect_client(
        self,
        client: socketio.AsyncClient,
        api_key: str,
        transport: str,
    ) -> None:
        await client.connect(
            self.url,
            auth={"api_key": api_key},
            transports=[transport],
            wait_timeout=5,
        )
        self.assertTrue(client.connected)
        self.assertEqual(client.eio.transport(), transport)

    def test_authenticated_websocket_tenant_scope_and_polling_fallback(self):
        run_coroutine_sync(
            self.run_with_cleanup(
                self._test_authenticated_websocket_tenant_scope_and_polling_fallback()
            )
        )

    async def _test_authenticated_websocket_tenant_scope_and_polling_fallback(self):
        received_a: list[dict] = []
        received_b: list[dict] = []
        delivered_a = asyncio.Event()
        delivered_b = asyncio.Event()

        client_a = self.new_client()
        client_b = self.new_client()
        fallback_client = self.new_client()

        async def on_a_progress(event):
            received_a.append(event)
            if event.get("scan_id") == "scan-a-barrier":
                delivered_a.set()

        async def on_b_progress(event):
            received_b.append(event)
            if event.get("scan_id") == "scan-b-private":
                delivered_b.set()

        client_a.on("scan_progress", on_a_progress)
        client_b.on("scan_progress", on_b_progress)
        await self.connect_client(client_a, "transport-a-key", "websocket")
        await self.connect_client(client_b, "transport-b-key", "websocket")
        await self.connect_client(fallback_client, "transport-a-key", "polling")

        tenant_by_scan = {
            "scan-b-private": "transport-b",
            "scan-a-barrier": "transport-a",
        }
        with (
            patch.object(
                api_server.state_mgr,
                "get_scan_state",
                side_effect=lambda scan_id: {
                    "tenant_id": tenant_by_scan[scan_id],
                    "events": [],
                },
            ),
            patch.object(api_server, "_update_scan_state"),
        ):
            api_server.emit_progress("scan-b-private", "tenant B event")
            api_server.emit_progress("scan-a-barrier", "tenant A barrier")

        await asyncio.wait_for(delivered_a.wait(), timeout=5)
        await asyncio.wait_for(delivered_b.wait(), timeout=5)
        self.assertFalse(any(
            event.get("scan_id") == "scan-b-private"
            for event in received_a
        ))
        self.assertEqual(
            [event["scan_id"] for event in received_b],
            ["scan-b-private"],
        )
        self.assertEqual(client_a.eio.transport(), "websocket")
        self.assertEqual(client_b.eio.transport(), "websocket")
        self.assertEqual(fallback_client.eio.transport(), "polling")

    def test_websocket_authentication_and_reconnection(self):
        run_coroutine_sync(
            self.run_with_cleanup(
                self._test_websocket_authentication_and_reconnection()
            )
        )

    async def _test_websocket_authentication_and_reconnection(self):
        unauthenticated = self.new_client()
        with self.assertRaises(socketio.exceptions.ConnectionError):
            await unauthenticated.connect(
                self.url,
                transports=["websocket"],
                wait_timeout=5,
            )

        client = self.new_client()
        events: list[dict] = []
        received = asyncio.Event()

        async def on_progress(event):
            events.append(event)
            received.set()

        client.on("scan_progress", on_progress)
        await self.connect_client(client, "transport-a-key", "websocket")
        await client.disconnect()
        await self.connect_client(client, "transport-a-key", "websocket")

        with (
            patch.object(
                api_server.state_mgr,
                "get_scan_state",
                return_value={"tenant_id": "transport-a", "events": []},
            ),
            patch.object(api_server, "_update_scan_state"),
        ):
            api_server.emit_progress("scan-after-reconnect", "reconnected")

        await asyncio.wait_for(received.wait(), timeout=5)
        matching_events = [
            event for event in events
            if event.get("scan_id") == "scan-after-reconnect"
        ]
        self.assertEqual(len(matching_events), 1)
        self.assertEqual(client.eio.transport(), "websocket")


if __name__ == "__main__":
    unittest.main()
