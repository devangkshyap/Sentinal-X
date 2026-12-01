from __future__ import annotations

import os
import sqlite3
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType
from unittest.mock import Mock, patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.storage.db import init_db
from scanner.storage.repository import StorageRepository
from scanner.storage.db import _migrate_nullable_finding_cvss
from scanner.core.models import Finding, ScanConfig


class BackendStorageConfigurationTests(unittest.TestCase):
    def test_sqlite_finding_cvss_storage_preserves_unassessed_and_zero_scores(self):
        with TemporaryDirectory() as directory:
            db_path = str(Path(directory) / "findings.sqlite3")
            with StorageRepository(path=db_path) as repository:
                cvss_column = next(
                    row for row in repository.conn.execute(
                        "PRAGMA table_info(findings)"
                    )
                    if row["name"] == "cvss_score"
                )
                self.assertEqual(cvss_column["notnull"], 0)
                self.assertIsNone(cvss_column["dflt_value"])
                repository.create_scan(ScanConfig(
                    scan_id="scan-cvss",
                    target_base_url="https://example.test",
                ))
                unassessed = Finding.from_legacy({
                    "finding_id": "finding-unassessed",
                    "type": "header-missing",
                    "cvss_score": None,
                }, scan_id="scan-cvss")
                zero_score = Finding.from_legacy({
                    "finding_id": "finding-zero",
                    "type": "informational-observation",
                    "cvss_score": 0.0,
                    "cvss_vector": (
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
                    ),
                }, scan_id="scan-cvss")
                repository.save_finding(unassessed)
                repository.save_finding(zero_score)

                stored_scores = {
                    row["finding_id"]: row["cvss_score"]
                    for row in repository.conn.execute(
                        "SELECT finding_id, cvss_score FROM findings"
                    )
                }
                self.assertIsNone(stored_scores["finding-unassessed"])
                self.assertEqual(stored_scores["finding-zero"], 0.0)
                findings = {
                    finding["finding_id"]: finding
                    for finding in repository.list_findings("scan-cvss")
                }
                self.assertIsNone(findings["finding-unassessed"]["cvss_score"])
                self.assertEqual(findings["finding-zero"]["cvss_score"], 0.0)

    def test_legacy_sqlite_cvss_column_migrates_without_losing_zero(self):
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute(
            """
            CREATE TABLE findings (
                finding_id TEXT PRIMARY KEY,
                cvss_score REAL NOT NULL DEFAULT 0,
                raw_json TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX idx_legacy_findings_cvss ON findings(cvss_score)"
        )
        connection.executemany(
            "INSERT INTO findings (finding_id, cvss_score, raw_json) VALUES (?, ?, ?)",
            (
                ("unassessed", 0.0, '{"cvss_score": null}'),
                ("assessed-zero", 0.0, '{"cvss_score": 0.0}'),
            ),
        )

        _migrate_nullable_finding_cvss(connection)

        score_column = next(
            row for row in connection.execute("PRAGMA table_info(findings)")
            if row["name"] == "cvss_score"
        )
        self.assertEqual(score_column["notnull"], 0)
        self.assertIsNone(score_column["dflt_value"])
        scores = {
            row["finding_id"]: row["cvss_score"]
            for row in connection.execute(
                "SELECT finding_id, cvss_score FROM findings"
            )
        }
        self.assertIsNone(scores["unassessed"])
        self.assertEqual(scores["assessed-zero"], 0.0)
        self.assertTrue(connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='index' "
            "AND name='idx_legacy_findings_cvss'"
        ).fetchone())
        connection.close()

    def test_sqlite_repository_persists_crud_and_rolls_back_temporary_transactions(self):
        with TemporaryDirectory() as directory:
            db_path = str(Path(directory) / "storage.sqlite3")
            with StorageRepository(path=db_path) as repository:
                self.assertIsInstance(repository.conn, sqlite3.Connection)
                repository.save_scan_state(
                    "scan-persisted",
                    {
                        "status": "completed",
                        "target": "http://127.0.0.1",
                        "url_telemetry": {"successfully_tested": 2},
                    },
                )
                repository.save_workflow(
                    "workflow-persisted",
                    "tenant-a",
                    {"name": "Initial", "steps": []},
                    "2026-01-01T00:00:00Z",
                    "2026-01-01T00:00:00Z",
                )
                repository.save_workflow(
                    "workflow-persisted",
                    "tenant-a",
                    {"name": "Updated", "steps": [{"type": "scan"}]},
                    "2026-01-01T00:00:00Z",
                    "2026-01-02T00:00:00Z",
                )
                repository.save_workflow(
                    "workflow-persisted",
                    "tenant-b",
                    {"name": "Other tenant", "steps": []},
                    "2026-01-01T00:00:00Z",
                    "2026-01-03T00:00:00Z",
                )
                self.assertEqual(
                    repository.get_workflow("workflow-persisted", "tenant-a")["name"],
                    "Updated",
                )
                self.assertIsNone(repository.get_workflow("workflow-persisted", "tenant-b"))
                self.assertEqual(repository.conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)

                repository.conn.execute("BEGIN")
                repository.conn.execute(
                    """
                    INSERT INTO scan_states (
                        scan_id, status, target, mode, updated_at, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "scan-rolled-back",
                        "running",
                        "http://127.0.0.1",
                        "safe",
                        "2026-01-04T00:00:00Z",
                        '{"status":"running"}',
                    ),
                )
                repository.conn.rollback()
                self.assertIsNone(repository.get_scan_state("scan-rolled-back"))

            with StorageRepository(path=db_path) as reopened:
                self.assertEqual(
                    reopened.get_scan_state("scan-persisted")["url_telemetry"],
                    {"successfully_tested": 2},
                )
                self.assertEqual(
                    reopened.get_workflow("workflow-persisted", "tenant-a")["name"],
                    "Updated",
                )
                self.assertTrue(reopened.delete_workflow("workflow-persisted", "tenant-a"))
                self.assertFalse(reopened.delete_workflow("workflow-persisted", "tenant-a"))

    def test_sqlite_repository_serializes_concurrent_state_writes(self):
        with TemporaryDirectory() as directory:
            with StorageRepository(path=str(Path(directory) / "concurrent.sqlite3")) as repository:
                def write_state(index):
                    repository.save_scan_state(
                        f"scan-{index}",
                        {"status": "completed", "target": f"http://127.0.0.1/{index}"},
                    )

                with ThreadPoolExecutor(max_workers=4) as executor:
                    list(executor.map(write_state, range(24)))

                states = repository.list_scan_states(limit=30)
                self.assertEqual(len(states), 24)
                self.assertTrue(all(state["status"] == "completed" for state in states.values()))

    def test_repository_ignores_legacy_secprobe_flag_and_logs_secprobe_flag_name(self):
        with TemporaryDirectory() as directory:
            db_path = str(Path(directory) / "secprobe.sqlite3")
            output = StringIO()
            with patch.dict(
                os.environ,
                {
                    "DATABASE_URL": "postgresql://user:password@localhost/secprobe",
                    "secprobe_ENABLE_POSTGRES": "true",
                },
                clear=True,
            ), redirect_stdout(output):
                repository = StorageRepository(path=db_path)
                repository.close()

            self.assertIn(
                "SECPROBE_A_ENABLE_POSTGRES is not enabled",
                output.getvalue(),
            )
            self.assertNotIn("secprobe_ENABLE_POSTGRES", output.getvalue())

    def test_database_bootstrap_uses_secprobe_postgres_flag(self):
        sentinel_connection = Mock()
        psycopg_module = ModuleType("psycopg2")
        psycopg_module.connect = Mock(return_value=sentinel_connection)
        with patch.dict(
            os.environ,
            {
                "DATABASE_URL": "postgresql://user:password@localhost/secprobe",
                "SECPROBE_A_ENABLE_POSTGRES": "true",
            },
            clear=True,
        ), patch.dict(
            sys.modules,
            {"psycopg2": psycopg_module},
        ):
            connection = init_db()

        self.assertIs(connection, sentinel_connection)
        psycopg_module.connect.assert_called_once()


if __name__ == "__main__":
    unittest.main()
