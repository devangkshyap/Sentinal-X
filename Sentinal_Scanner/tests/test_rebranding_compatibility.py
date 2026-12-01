from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scanner.core.config import get_product_env
from scanner.manual.browser_launcher import (
    SecProbeABrowserController,
    secprobeBrowserController,
)
from scanner.manual.certificates import SecProbeCAManager, secprobeCAManager
from scanner.manual.mitm_addon import SecProbeMITMAddon, secprobeMITMAddon
from scanner.manual.proxy import SecProbeProxyController, secprobeProxyController


class RebrandingCompatibilityTests(unittest.TestCase):
    def test_secprobe_environment_value_precedes_legacy_alias(self):
        with patch(
            "scanner.core.config.os.environ",
            {
                "SECPROBE_EXAMPLE_SETTING": "new-value",
                "secprobe_EXAMPLE_SETTING": "legacy-value",
            },
        ):
            self.assertEqual(
                get_product_env("SECPROBE_EXAMPLE_SETTING"),
                "new-value",
            )

    def test_empty_secprobe_environment_value_falls_back_to_legacy_alias(self):
        with patch(
            "scanner.core.config.os.environ",
            {
                "SECPROBE_EXAMPLE_SETTING": "",
                "secprobe_EXAMPLE_SETTING": "legacy-value",
            },
        ):
            self.assertEqual(
                get_product_env("SECPROBE_EXAMPLE_SETTING"),
                "legacy-value",
            )

    def test_stopped_environment_patch_does_not_override_current_value(self):
        stale_patch = patch.dict(
            os.environ,
            {"SECPROBE_EXAMPLE_SETTING": "stale-value"},
        )
        stale_patch.start()
        stale_patch.stop()

        with patch.dict(
            os.environ,
            {"SECPROBE_EXAMPLE_SETTING": "current-value"},
        ):
            self.assertEqual(
                get_product_env("SECPROBE_EXAMPLE_SETTING"),
                "current-value",
            )

    def test_runtime_environment_lookup_does_not_scan_gc_objects(self):
        with patch.dict(
            os.environ,
            {"SECPROBE_RUNTIME_LOOKUP": ""},
        ):
            with patch("gc.get_objects") as get_objects:
                self.assertEqual(
                    get_product_env("SECPROBE_RUNTIME_LOOKUP", "default"),
                    "default",
                )
                get_objects.assert_not_called()

    def test_renamed_manual_components_keep_legacy_import_aliases(self):
        self.assertIs(secprobeBrowserController, SecProbeABrowserController)
        self.assertIs(secprobeCAManager, SecProbeCAManager)
        self.assertIs(secprobeProxyController, SecProbeProxyController)
        self.assertIs(secprobeMITMAddon, SecProbeMITMAddon)


if __name__ == "__main__":
    unittest.main()
