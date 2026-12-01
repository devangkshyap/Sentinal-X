from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import api_server


class FakeScanStateManager:
    def __init__(self):
        self.states = {}

    def get_scan_state(self, scan_id):
        return self.states.get(scan_id)

    def set_scan_state(self, scan_id, state):
        self.states[scan_id] = state

    def get_all_scans(self):
        return list(self.states.values())


class FakeScanRepository:
    def __init__(self, states):
        self.states = states
        self.saved = {}

    def list_scan_states(self):
        return self.states

    def save_scan_state(self, scan_id, state):
        self.saved[scan_id] = state


class BackendScanRecoveryTests(unittest.TestCase):
    def test_terminal_scan_status_cannot_be_overwritten_by_late_worker_updates(self):
        scan_id = "timed-out-scan"
        manager = FakeScanStateManager()
        manager.set_scan_state(
            scan_id,
            {"scan_id": scan_id, "status": "failed", "error": "timed out"},
        )

        with (
            patch.object(api_server, "state_mgr", manager),
            patch.dict(api_server.active_scans, {}, clear=True),
            patch.object(api_server, "_persist_scan_state"),
        ):
            completed = api_server._set_scan_state(
                scan_id,
                {"scan_id": scan_id, "status": "completed", "findings": []},
            )
            updated = api_server._update_scan_state(
                scan_id,
                {"status": "running", "error": ""},
            )

        self.assertEqual(completed["status"], "failed")
        self.assertEqual(updated["status"], "failed")
        self.assertEqual(manager.get_scan_state(scan_id)["status"], "failed")
        self.assertEqual(manager.get_scan_state(scan_id)["error"], "timed out")

    def test_scan_state_lookup_falls_back_to_listed_states(self):
        scan_id = "persisted-scan"
        state = {"scan_id": scan_id, "status": "failed"}
        manager = FakeScanStateManager()
        manager.set_scan_state(scan_id, state)

        with patch.object(api_server, "state_mgr", manager):
            with patch.dict(api_server.active_scans, {}, clear=True):
                with patch.object(manager, "get_scan_state", return_value=None):
                    self.assertEqual(api_server._get_scan_state(scan_id), state)

    def test_restore_marks_running_scans_from_before_backend_start_as_interrupted(self):
        scan_started_at = "2026-10-08T09:08:33+00:00"
        backend_started_at = datetime(2026, 10, 8, 9, 12, tzinfo=timezone.utc)
        stale_state = {
            "scan_id": "interrupted",
            "status": "running",
            "started_at": scan_started_at,
            "events": [{"type": "phase", "message": "Phase 1: Crawling target..."}],
        }
        fresh_state = {
            "scan_id": "active",
            "status": "running",
            "started_at": "2026-10-08T09:13:00+00:00",
            "events": [],
        }
        repository = FakeScanRepository(
            {"interrupted": stale_state, "active": fresh_state},
        )
        state_manager = FakeScanStateManager()

        restored_before_test = api_server._scan_states_restored
        try:
            api_server._scan_states_restored = False
            with patch.object(
                api_server,
                "_BACKEND_STARTED_AT",
                backend_started_at,
            ), patch.object(api_server, "state_mgr", state_manager):
                api_server._restore_scan_states(repository)
        finally:
            api_server._scan_states_restored = restored_before_test

        recovered = state_manager.get_scan_state("interrupted")
        self.assertEqual(recovered["status"], "failed")
        self.assertIn("backend restarted", recovered["error"])
        self.assertEqual(recovered["events"][-1]["type"], "phase")
        self.assertEqual(repository.saved["interrupted"]["status"], "failed")
        self.assertEqual(state_manager.get_scan_state("active")["status"], "running")
        self.assertNotIn("active", repository.saved)

    def test_recovery_does_not_rewrite_completed_scans(self):
        state = {
            "status": "completed",
            "started_at": "2026-10-08T09:08:33+00:00",
        }

        self.assertFalse(
            api_server._scan_was_interrupted(
                state,
                datetime(2026, 10, 8, 9, 12, tzinfo=timezone.utc),
            )
        )

    def test_partially_completed_is_terminal_and_not_overwritten_by_timeout(self):
        scan_id = "partial-scan"
        manager = FakeScanStateManager()
        manager.set_scan_state(
            scan_id,
            {"scan_id": scan_id, "status": "partially_completed", "findings": [{"type": "header-missing"}]},
        )

        with (
            patch.object(api_server, "state_mgr", manager),
            patch.dict(api_server.active_scans, {}, clear=True),
            patch.object(api_server, "_persist_scan_state"),
            patch.object(api_server.time, "sleep", return_value=None),
        ):
            api_server._watch_scan_timeout(scan_id, 1)
            late_update = api_server._update_scan_state(scan_id, {"status": "failed", "error": "late"})

        self.assertEqual(manager.get_scan_state(scan_id)["status"], "partially_completed")
        self.assertEqual(late_update["status"], "partially_completed")

    def test_emit_progress_persists_current_stage_monotonic_seq_and_redacts_secrets(self):
        scan_id = "stage-scan"
        manager = FakeScanStateManager()
        manager.set_scan_state(scan_id, {"scan_id": scan_id, "status": "running", "tenant_id": "org_test"})
        emitted = []

        with (
            patch.object(api_server, "state_mgr", manager),
            patch.dict(api_server.active_scans, {}, clear=True),
            patch.object(api_server, "_persist_scan_state"),
            patch.object(api_server.socketio, "emit", side_effect=lambda ev, payload, **kw: emitted.append((ev, payload))),
        ):
            api_server.emit_progress(scan_id, "Crawling target", "phase", stage="Crawling")
            api_server.emit_progress(scan_id, "Authorization: Bearer supersecret12345", "info")

        state = manager.get_scan_state(scan_id)
        self.assertEqual(state["current_stage"], "Crawling")
        self.assertEqual(state["event_seq"], 2)
        self.assertEqual([e["seq"] for e in state["events"]], [1, 2])
        self.assertNotIn("supersecret12345", state["events"][1]["message"])
        self.assertEqual(len(emitted), 4)

    def test_health_endpoint_reports_redis_fallback_and_websocket(self):
        client = api_server.app.test_client()
        resp = client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        payload = resp.get_json()
        self.assertEqual(payload["status"], "healthy")
        self.assertIn("services", payload)
        self.assertIn("redis", payload["services"])
        self.assertIn(payload["services"]["redis"]["mode"], {"in_memory", "redis"})
        self.assertTrue(payload["services"]["websocket"]["enabled"])

    def test_redis_state_manager_falls_back_when_redis_unreachable(self):
        from scanner.core.redis_state import RedisStateManager

        with patch.dict("os.environ", {"SECPROBE_ENABLE_REDIS": "true", "REDIS_URL": "redis://127.0.0.1:6399/0"}):
            mgr = RedisStateManager()
            mgr.set_scan_state("s1", {"status": "running"})
            self.assertEqual(mgr.get_scan_state("s1"), {"status": "running"})
            health = mgr.health_status()
            self.assertEqual(health["mode"], "in_memory")
            self.assertEqual(health["status"], "fallback")


if __name__ == "__main__":
    unittest.main()
