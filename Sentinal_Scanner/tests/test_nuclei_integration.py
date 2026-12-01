from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from api_server import _run_async_sync
from scanner.integrations.nuclei_adapter import (
    NucleiAdapter,
    NucleiRunConfig,
    NucleiRunResult,
    _read_bounded,
    finding_from_nuclei,
)
from scanner.integrations.nuclei_manager import nuclei_version
from scanner.security.api_validation import ScanRequestSchema
from scanner.core.models import ScanConfig
from scanner.core.product_identity import PRODUCT_NAME
from scanner.reporting.json_export import build_scan_json
from scanner.utils.deduplication import normalize_and_deduplicate_findings


class NucleiIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_json_report_uses_secprobe_brand_for_internal_engine_alias(self):
        payload = build_scan_json(
            scan_config=ScanConfig(
                scan_id="scan-brand",
                target_base_url="https://example.test",
            ),
            legacy_findings=[{
                "type": "ssrf",
                "url": "https://example.test/login",
                "source_engine": "secprobe",
                "source_engines": ["secprobe", "nuclei"],
                "evidence": "Finding evidence",
                "occurrences": [{
                    "source_engine": "secprobe",
                    "evidence": "Occurrence evidence",
                }],
            }],
            metadata={"scanner_engines": ["secprobe", "nuclei"]},
        )

        finding = payload["findings"][0]
        self.assertEqual(payload["metadata"]["scanner_engines"], [PRODUCT_NAME, "Nuclei"])
        self.assertEqual(finding["source_engine"], PRODUCT_NAME)
        self.assertEqual(finding["source_engines"], [PRODUCT_NAME, "Nuclei"])
        self.assertEqual(finding["occurrences"][0]["source_engine"], PRODUCT_NAME)

    async def test_version_parser_prefers_engine_version_over_runtime_warning(self):
        completed = type(
            "Completed",
            (),
            {
                "stdout": "",
                "stderr": (
                    "WARNING: runtime compatibility warning\n"
                    "[INF] Nuclei Engine Version: v3.11.1\n"
                ),
            },
        )()
        with patch(
            "scanner.integrations.nuclei_manager.subprocess.run",
            return_value=completed,
        ):
            version = nuclei_version("nuclei")

        self.assertEqual(version, "v3.11.1")

    async def test_scan_request_accepts_explicit_nuclei_opt_in(self):
        request = ScanRequestSchema(
            url="https://example.test",
            nuclei=True,
        )

        self.assertTrue(request.nuclei)

    async def test_output_reader_retains_only_the_configured_limit(self):
        stream = asyncio.StreamReader()
        stream.feed_data(b"abcdef")
        stream.feed_eof()

        retained, exceeded = await _read_bounded(stream, 4)

        self.assertEqual(retained, b"abcd")
        self.assertTrue(exceeded)

    async def test_async_bridge_uses_separate_loop_when_caller_loop_is_running(self):
        caller_loop = asyncio.get_running_loop()

        async def get_loop():
            return asyncio.get_running_loop()

        worker_loop = _run_async_sync(get_loop())

        self.assertIsNot(worker_loop, caller_loop)
        self.assertTrue(worker_loop.is_closed())

    async def test_adapter_rejects_output_above_limit_without_buffering_it_all(self):
        class FakeProcess:
            def __init__(self):
                self.stdout = asyncio.StreamReader()
                self.stderr = asyncio.StreamReader()
                self.stdout.feed_data(b"012345")
                self.stdout.feed_eof()
                self.stderr.feed_eof()
                self.returncode = None

            async def wait(self):
                self.returncode = 0
                return self.returncode

            def kill(self):
                self.returncode = -9

        process = FakeProcess()
        adapter = NucleiAdapter(binary="test-nuclei")
        config = NucleiRunConfig(
            scan_id="scan-test",
            targets=["https://example.test"],
            target_base_url="https://example.test",
            templates=["safe.yaml"],
            nuclei_binary="test-nuclei",
        )

        async def create_process(*_, **__):
            return process

        with (
            patch("scanner.integrations.nuclei_adapter.MAX_NUCLEI_OUTPUT_BYTES", 4),
            patch("scanner.integrations.nuclei_adapter.validate_http_target"),
            patch.object(adapter, "build_command", return_value=["test-nuclei"]),
            patch(
                "scanner.integrations.nuclei_adapter.asyncio.create_subprocess_exec",
                side_effect=create_process,
            ),
        ):
            result = await adapter.run_async(config)

        self.assertEqual(result.raw_count, 0)
        self.assertTrue(any("exceeded the 10 MiB" in error for error in result.errors))

    async def test_exit_code_one_is_a_failure_and_stderr_is_bounded_and_redacted(self):
        class FakeProcess:
            def __init__(self):
                self.stdout = asyncio.StreamReader()
                self.stderr = asyncio.StreamReader()
                self.stdout.feed_eof()
                self.stderr.feed_data(
                    b"scan failed Authorization: Bearer "
                    b"never-share-this-token; api_key=never-share-this-key"
                )
                self.stderr.feed_eof()
                self.returncode = None

            async def wait(self):
                self.returncode = 1
                return self.returncode

            def kill(self):
                self.returncode = -9

        adapter = NucleiAdapter(binary="test-nuclei")
        config = NucleiRunConfig(
            scan_id="scan-test",
            targets=["https://example.test/?token=target-secret-value"],
            templates=["safe.yaml"],
            nuclei_binary="test-nuclei",
        )

        async def create_process(*_, **__):
            return FakeProcess()

        with (
            patch("scanner.integrations.nuclei_adapter.validate_http_target"),
            patch.object(adapter, "build_command", return_value=["test-nuclei"]),
            patch(
                "scanner.integrations.nuclei_adapter.asyncio.create_subprocess_exec",
                side_effect=create_process,
            ),
        ):
            result = await adapter.run_async(config)

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.status, "scan_failed")
        self.assertTrue(result.errors)
        serialized = result.to_dict()
        self.assertNotIn("never-share-this-token", str(serialized))
        self.assertNotIn("never-share-this-key", str(serialized))
        self.assertNotIn("target-secret-value", str(serialized))
        self.assertLessEqual(len(result.stderr_summary), 500)

    async def test_nuclei_exit_status_distinguishes_common_failure_classes(self):
        cases = (
            (NucleiRunResult("scan", False, returncode=127), "missing_executable"),
            (NucleiRunResult("scan", True, returncode=124), "timeout"),
            (
                NucleiRunResult(
                    "scan",
                    True,
                    errors=["unknown flag: --invalid"],
                    returncode=2,
                ),
                "configuration_error",
            ),
            (
                NucleiRunResult(
                    "scan",
                    True,
                    errors=["Could not run nuclei: no templates provided for scan"],
                    returncode=1,
                ),
                "configuration_error",
            ),
            (
                NucleiRunResult(
                    "scan",
                    True,
                    errors=["Nuclei target blocked by policy"],
                    returncode=126,
                ),
                "blocked",
            ),
            (
                NucleiRunResult("scan", True, returncode=1),
                "scan_failed",
            ),
            (NucleiRunResult("scan", True, returncode=0), "completed"),
        )
        for result, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(result.status, expected)

    async def test_missing_templates_fail_before_starting_nuclei(self):
        adapter = NucleiAdapter(binary="test-nuclei")
        with tempfile.TemporaryDirectory() as template_dir:
            with patch(
                "scanner.integrations.nuclei_adapter.managed_template_dir",
                return_value=Path(template_dir),
            ):
                config = NucleiRunConfig(
                    scan_id="scan-no-templates",
                    targets=["https://example.test"],
                    nuclei_binary="test-nuclei",
                )
            with patch(
                "scanner.integrations.nuclei_adapter.asyncio.create_subprocess_exec"
            ) as create_process:
                result = await adapter.run_async(config)

        self.assertEqual(result.status, "configuration_error")
        self.assertEqual(result.returncode, 2)
        self.assertIn("No Nuclei templates", result.errors[0])
        create_process.assert_not_called()

    async def test_template_maps_and_missing_cvss_remains_unassessed(self):
        finding = finding_from_nuclei(
            {
                "template-id": "ssrf-detection",
                "matched-at": "https://example.test/login?url=127.0.0.1",
                "info": {
                    "name": "SSRF detection",
                    "severity": "high",
                    "tags": ["ssrf"],
                },
                "request": "Authorization: Bearer test-secret-long-token",
            },
            NucleiRunConfig(
                scan_id="scan-test",
                target_base_url="https://example.test",
                targets=["https://example.test"],
            ),
        )

        self.assertEqual(finding.vuln_type, "ssrf")
        self.assertEqual(finding.parameter_name, "url")
        self.assertIsNone(finding.cvss_score)
        self.assertEqual(finding.cvss_vector, "")
        self.assertNotIn(
            "test-secret-long-token",
            finding.metadata["nuclei"]["request"],
        )

    async def test_matching_secprobe_and_nuclei_findings_normalize_together(self):
        target = "https://example.test/login?url=127.0.0.1"
        nuclei = finding_from_nuclei(
            {
                "template-id": "ssrf-detection",
                "matched-at": target,
                "info": {
                    "name": "SSRF detection",
                    "severity": "high",
                    "tags": ["ssrf"],
                },
            },
            NucleiRunConfig(
                scan_id="scan-test",
                target_base_url="https://example.test",
                targets=["https://example.test"],
            ),
        ).to_dict()
        secprobe = {
            "type": "ssrf",
            "url": target,
            "method": "GET",
            "param": "url",
            "severity": "high",
            "source_engine": "secprobe",
            "evidence": "SecProbe A confirmed the SSRF behavior.",
        }

        normalized = normalize_and_deduplicate_findings(
            [secprobe, nuclei],
            target_url="https://example.test",
        )

        self.assertEqual(len(normalized), 1)
        self.assertEqual(set(normalized[0]["source_engines"]), {"secprobe", "nuclei"})
        self.assertEqual(normalized[0]["occurrence_count"], 1)
        self.assertEqual(len(normalized[0]["occurrences"]), 1)
