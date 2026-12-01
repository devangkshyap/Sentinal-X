from __future__ import annotations

import os
import sys
import unittest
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


class BackendStorageConfigurationTests(unittest.TestCase):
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
