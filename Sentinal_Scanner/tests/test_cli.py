from __future__ import annotations

import argparse
import contextlib
import importlib
import io
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from cli.__main__ import build_parser, main
from cli.commands import CliError, _ai, _attack_paths, _findings, _report, _resolve_report_path, _risk, _scan, _scans


class EmptyRepository:
    def __init__(self, scans=None):
        self.scans = scans or {}

    def list_scan_states(self, limit=100):
        return self.scans

    def get_scan_state(self, scan_id):
        return self.scans.get(scan_id)

    def get_scan(self, scan_id):
        return None

    def list_findings(self, scan_id):
        return []


def backend_with(scans=None):
    repository = EmptyRepository(scans)
    return SimpleNamespace(
        _storage_repo=lambda: repository,
        _get_scan_state=lambda scan_id: repository.get_scan_state(scan_id),
    )


class CliTests(unittest.TestCase):
    def test_help(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as raised:
            main(["--help"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("scan", output.getvalue())
        self.assertIn("report", output.getvalue())
        self.assertIn("ai", output.getvalue())

    def test_no_command_shows_help(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main([])
        self.assertEqual(result, 0)
        self.assertIn("usage: secprobe", output.getvalue())

    def test_version(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(["version"])
        self.assertEqual(result, 0)
        self.assertIn("SecProbe v4.0.0", output.getvalue())

    def test_cli_error_output_redacts_credential_like_values(self):
        error_output = io.StringIO()
        with patch("cli.__main__.run_command", side_effect=CliError("Request failed: token=abcdefgh123456")):
            with contextlib.redirect_stderr(error_output):
                result = main(["scans"])
        self.assertEqual(result, 2)
        self.assertNotIn("abcdefgh123456", error_output.getvalue())
        self.assertIn("[REDACTED]", error_output.getvalue())

    def test_scan_arguments_include_supported_configuration(self):
        args = build_parser().parse_args([
            "scan",
            "https://example.com",
            "--depth",
            "3",
            "--timeout",
            "30",
        ])
        self.assertEqual(args.target, "https://example.com")
        self.assertEqual(args.depth, 3)
        self.assertEqual(args.timeout, 30)
        self.assertIsNone(args.nuclei)
        self.assertIsNone(args.profile)
        self.assertIsNone(args.sequence_file)

    def test_scan_arguments_accept_profiles_and_sequence_workflow_file(self):
        args = build_parser().parse_args([
            "scan",
            "https://example.com",
            "--profile",
            "deep",
            "--sequence-file",
            "workflow.json",
        ])
        self.assertEqual(args.profile, "deep")
        self.assertEqual(args.sequence_file, "workflow.json")

    def test_scan_profiles_include_api_and_full(self):
        parser = build_parser()
        for profile in ("quick", "standard", "deep", "api", "full"):
            args = parser.parse_args(["scan", "https://api.example.test", "--profile", profile])
            self.assertEqual(args.profile, profile)
        api_args = parser.parse_args(["api", "scan", "https://api.example.test"])
        self.assertIsNone(api_args.profile)

    def test_sast_accepts_github_and_local_repository_inputs(self):
        parser = build_parser()
        github = parser.parse_args([
            "sast", "--repo", "https://github.com/owner/repository", "--branch", "main"
        ])
        self.assertEqual(github.repo, "https://github.com/owner/repository")
        self.assertEqual(github.branch, "main")
        local = parser.parse_args(["sast", "--local", "C:\\src\\repository"])
        self.assertEqual(local.local, "C:\\src\\repository")

    def test_scan_nuclei_flag_is_opt_in_and_can_be_disabled(self):
        parser = build_parser()
        self.assertTrue(parser.parse_args(["scan", "https://example.com", "--nuclei"]).nuclei)
        self.assertFalse(parser.parse_args(["scan", "https://example.com", "--no-nuclei"]).nuclei)

    def test_api_scan_arguments_include_supported_importers(self):
        args = build_parser().parse_args([
            "api", "scan", "https://api.example.com",
            "--openapi", "openapi.yaml",
            "--postman", "collection.json",
            "--har", "capture.har",
            "--graphql", "schema.graphql",
            "--websocket", "wss://api.example.com/socket",
        ])
        self.assertEqual(args.api_command, "scan")
        self.assertEqual(args.openapi, ["openapi.yaml"])
        self.assertEqual(args.websocket_urls, ["wss://api.example.com/socket"])

    def test_attack_paths_command_displays_stored_backend_paths(self):
        backend = backend_with({"scan-1": {
            "status": "completed",
            "attack_paths": [{
                "title": "SQL injection impact path",
                "status": "POTENTIAL",
                "risk_level": "HIGH",
                "entry_point": {"method": "POST", "url": "https://api.example.com/users"},
                "finding_ids": ["finding-1"],
                "impact": "Database query influence may expose records.",
            }],
        }})
        output = io.StringIO()
        with patch("cli.commands._load_backend", return_value=backend):
            with contextlib.redirect_stdout(output):
                result = _attack_paths(argparse.Namespace(scan_id="scan-1"))
        self.assertEqual(result, 0)
        self.assertIn("POTENTIAL", output.getvalue())
        self.assertIn("finding-1", output.getvalue())

    def test_risk_command_displays_the_stored_assessment(self):
        assessment = {
            "security_score": 42,
            "overall_risk": "MEDIUM",
            "risk_distribution": {
                "critical": 0,
                "high": 0,
                "medium": 1,
                "low": 0,
                "info": 0,
            },
            "top_risks": [{
                "finding_name": "Crypto Mixed Content",
                "risk_score": 58,
                "risk_level": "MEDIUM",
                "priority": "P3",
            }],
        }
        scan = {"status": "completed", "risk_assessment": assessment}
        backend = backend_with({"scan-1": scan})
        backend._ensure_scan_risk = lambda scan_id, state: state
        output = io.StringIO()

        with patch("cli.commands._load_backend", return_value=backend):
            with contextlib.redirect_stdout(output):
                result = _risk(argparse.Namespace(scan_id="scan-1"))

        self.assertEqual(result, 0)
        self.assertIn("Security Score: 42/100", output.getvalue())
        self.assertIn("Overall Risk: MEDIUM", output.getvalue())
        self.assertIn("Risk Distribution:", output.getvalue())
        self.assertIn("Crypto Mixed Content", output.getvalue())

    def test_ai_command_displays_available_scan_analysis(self):
        backend = backend_with({"scan-1": {"status": "completed"}})
        backend._run_ai_analysis = lambda scan_id, fingerprint=None: ({
            "status": "available",
            "executive_summary": "Review the deterministic top risk.",
            "security_posture": "One assessed scan.",
            "key_risks": ["Known Finding"],
            "recommended_actions": ["Apply the specific remediation."],
        }, 200)
        output = io.StringIO()

        with patch("cli.commands._load_backend", return_value=backend):
            with contextlib.redirect_stdout(output):
                result = _ai(argparse.Namespace(scan_id="scan-1", finding=None))

        self.assertEqual(result, 0)
        self.assertIn("AI Security Analysis", output.getvalue())
        self.assertIn("Status: Available", output.getvalue())
        self.assertIn("Known Finding", output.getvalue())

    def test_ai_command_reports_disabled_without_fake_analysis(self):
        backend = backend_with({"scan-1": {"status": "completed"}})
        backend._run_ai_analysis = lambda scan_id, fingerprint=None: (
            {"status": "disabled"},
            200,
        )
        output = io.StringIO()

        with patch("cli.commands._load_backend", return_value=backend):
            with contextlib.redirect_stdout(output):
                result = _ai(argparse.Namespace(scan_id="scan-1", finding=None))

        self.assertEqual(result, 0)
        self.assertIn("Status: Disabled", output.getvalue())
        self.assertNotIn("Recommended Actions:", output.getvalue())

    def test_invalid_target_uses_backend_validation(self):
        args = argparse.Namespace(
            target="ftp://example.com",
            depth=2,
            timeout=10,
        )
        with self.assertRaisesRegex(CliError, "Invalid target URL"):
            _scan(args)

    def test_scans_command_reads_storage(self):
        output = io.StringIO()
        with patch("cli.commands._load_backend", return_value=backend_with()):
            with contextlib.redirect_stdout(output):
                result = _scans()
        self.assertEqual(result, 0)
        self.assertIn("Scan ID", output.getvalue())

    def test_findings_command_reports_missing_scan(self):
        args = argparse.Namespace(scan_id="missing-scan", severity=None)
        with patch("cli.commands._load_backend", return_value=backend_with()):
            with self.assertRaisesRegex(CliError, "Scan not found"):
                _findings(args)

    def test_findings_command_uses_repository(self):
        args = argparse.Namespace(scan_id="stored-scan", severity=None)
        backend = backend_with({"stored-scan": {"status": "completed"}})
        output = io.StringIO()
        with patch("cli.commands._load_backend", return_value=backend):
            with contextlib.redirect_stdout(output):
                result = _findings(args)
        self.assertEqual(result, 0)
        self.assertIn("No findings", output.getvalue())

    def test_report_command_reports_missing_scan(self):
        args = argparse.Namespace(
            scan_id="missing-scan",
            format=None,
            output=None,
        )
        with patch("cli.commands._load_backend", return_value=backend_with()):
            with self.assertRaisesRegex(CliError, "Scan not found"):
                _report(args)

    def test_cli_modules_import(self):
        self.assertIsNotNone(importlib.import_module("cli"))
        self.assertIsNotNone(importlib.import_module("cli.commands"))

    def test_legacy_report_path_resolves_to_secprobe_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory)
            current_report = reports / "secprobe_scan_scan-1_example.pdf"
            current_report.write_bytes(b"report")
            legacy_report = reports / "secprobebe_scan_scan-1_example.pdf"
            with patch("cli.commands.REPORTS_ROOT", reports):
                resolved = _resolve_report_path(str(legacy_report))
            self.assertEqual(resolved, current_report)

    def test_report_filename_uses_brand_target_and_unique_scan_id(self):
        backend = importlib.import_module("cli.commands")._load_backend()
        target = "https://Example.COM/security"

        self.assertEqual(
            backend._artifact_report_filename("scan-unique-123", target, "pdf"),
            "Sentinal_X_example-com_PDF_scan-unique-123.pdf",
        )
        self.assertEqual(
            backend._artifact_download_name(
                {"target": target},
                "scan-unique-123",
                "json",
            ),
            "Sentinal_X_example-com_JSON_scan-unique-123.json",
        )

    def test_database_migration_does_not_treat_destination_as_legacy_source(self):
        importlib.import_module("cli.commands")._load_backend()
        database = importlib.import_module("scanner.storage.db")
        with tempfile.TemporaryDirectory() as directory:
            current = Path(directory) / "secprobe.sqlite3"
            connection = sqlite3.connect(current)
            try:
                connection.execute("CREATE TABLE migration_test (value TEXT)")
                connection.execute("INSERT INTO migration_test VALUES ('preserved')")
                connection.commit()
            finally:
                connection.close()
            database._migrate_legacy_database(str(current))
            self.assertTrue(current.is_file())
            connection = sqlite3.connect(current)
            try:
                self.assertEqual(
                    connection.execute("SELECT value FROM migration_test").fetchone()[0],
                    "preserved",
                )
            finally:
                connection.close()

    def test_legacy_report_files_migrate_to_secprobe_filenames(self):
        backend = importlib.import_module("cli.commands")._load_backend()
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory)
            legacy = reports / "secprobebe_scan_scan-1_example.json"
            current = reports / "secprobe_scan_scan-1_example.json"
            legacy.write_text("{}", encoding="utf-8")
            with patch.object(backend, "REPORTS_DIR", str(reports)):
                backend._migrate_legacy_report_filenames()
            self.assertTrue(current.is_file())
            self.assertFalse(legacy.exists())

    def test_database_migration_preserves_existing_destination_data(self):
        importlib.import_module("cli.commands")._load_backend()
        database = importlib.import_module("scanner.storage.db")
        with tempfile.TemporaryDirectory() as directory:
            current = Path(directory) / "secprobe.sqlite3"
            connection = sqlite3.connect(current)
            try:
                connection.execute("CREATE TABLE current_data (value TEXT)")
                connection.execute("INSERT INTO current_data VALUES ('preserved')")
                connection.commit()
            finally:
                connection.close()

            database._migrate_legacy_database(str(current))
            self.assertTrue(current.is_file())
            connection = sqlite3.connect(current)
            try:
                self.assertEqual(
                    connection.execute("SELECT value FROM current_data").fetchone()[0],
                    "preserved",
                )
            finally:
                connection.close()

    def test_console_entry_point_is_declared(self):
        project = Path(__file__).resolve().parents[1] / "pyproject.toml"
        self.assertIn('secprobe = "cli.__main__:main"', project.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
