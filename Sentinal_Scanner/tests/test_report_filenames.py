from __future__ import annotations

import sys
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch


BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.reporting.report_filenames import report_filename
from scanner.reporting.file_output import atomic_write_bytes


class ReportFilenameTests(unittest.TestCase):
    def test_hostname_only_is_normalized_and_scan_id_is_shared(self):
        target = "https://user:secret@Juice-Shop.GitHub.io:8443/path?q=token#fragment"
        scan_id = "bd386ff2-d711-4386-8355-eb0da0a9e1a7"

        names = [
            report_filename(scan_id, target, extension)
            for extension in ("pdf", "json", "sarif", "xml")
        ]

        self.assertEqual(
            names,
            [
                f"Sentinal_X_juice-shop-github-io_PDF_{scan_id}.pdf",
                f"Sentinal_X_juice-shop-github-io_JSON_{scan_id}.json",
                f"Sentinal_X_juice-shop-github-io_SARIF_{scan_id}.sarif",
                f"Sentinal_X_juice-shop-github-io_XML_{scan_id}.xml",
            ],
        )
        self.assertNotIn("secret", " ".join(names))
        self.assertNotIn("token", " ".join(names))
        self.assertNotIn("8443", " ".join(names))
        self.assertNotIn("path", " ".join(names))

    def test_ipv4_and_ipv6_hostnames_are_safe(self):
        self.assertEqual(
            report_filename("scan-1", "http://127.0.0.1:8080/x", "json"),
            "Sentinal_X_127-0-0-1_JSON_scan-1.json",
        )
        ipv6 = report_filename("scan-2", "https://[2001:db8::1]:8443/?x=y", "pdf")
        self.assertEqual(ipv6, "Sentinal_X_2001-db8-1_PDF_scan-2.pdf")
        self.assertNotIn(":", ipv6)
        self.assertNotIn("/", ipv6)

    def test_distinct_scan_ids_do_not_overwrite_each_other(self):
        first = report_filename("scan-a", "https://example.com", "pdf")
        second = report_filename("scan-b", "https://example.com", "pdf")
        self.assertNotEqual(first, second)

    def test_unsupported_extension_is_rejected(self):
        with self.assertRaises(ValueError):
            report_filename("scan-1", "https://example.com", "../escape")

    def test_failed_atomic_replace_keeps_the_previous_report_intact(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "report.json"
            destination.write_bytes(b"previous")

            with patch(
                "scanner.reporting.file_output.os.replace",
                side_effect=OSError("simulated replace failure"),
            ):
                with self.assertRaisesRegex(OSError, "simulated replace failure"):
                    atomic_write_bytes(str(destination), b"new report")

            self.assertEqual(destination.read_bytes(), b"previous")
            self.assertEqual(
                [path.name for path in Path(directory).iterdir()],
                ["report.json"],
            )


if __name__ == "__main__":
    unittest.main()
