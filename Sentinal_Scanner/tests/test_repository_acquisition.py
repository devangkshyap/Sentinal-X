from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.utils.repository_acquisition import (
    RepositoryInputError,
    acquire_local_repository,
    acquire_github_repository,
    allowed_local_repository,
    validate_branch,
    validate_github_repository,
    validate_repository_tree,
)


class GitHubInputTests(unittest.TestCase):
    def test_normalizes_github_url_variants(self):
        for url in (
            "https://github.com/owner/repository",
            "https://github.com/owner/repository.git",
            "https://github.com/owner/repository/",
        ):
            with self.subTest(url=url):
                repository = validate_github_repository(url)
                self.assertEqual(repository.name, "owner/repository")
                self.assertEqual(
                    repository.canonical_url,
                    "https://github.com/owner/repository",
                )
                self.assertEqual(
                    repository.clone_url,
                    "https://github.com/owner/repository.git",
                )

    def test_rejects_non_github_insecure_credential_and_ambiguous_urls(self):
        invalid_urls = (
            "https://evil-example.com/owner/repository",
            "https://user:password@github.com/owner/repository",
            "http://github.com/owner/repository",
            "file:///C:/secret/repository",
            "https://github.com/owner/repository/extra",
            "https://github.com//owner/repository",
        )
        for url in invalid_urls:
            with self.subTest(url=url), self.assertRaises(RepositoryInputError):
                validate_github_repository(url)

    def test_validates_branch_using_git_ref_rules(self):
        with patch(
            "scanner.utils.repository_acquisition.subprocess.run",
            return_value=SimpleNamespace(returncode=0),
        ) as run:
            self.assertEqual(validate_branch("feature/security"), "feature/security")
        self.assertEqual(run.call_args.args[0], [
            "git", "check-ref-format", "--branch", "feature/security"
        ])

        with patch(
            "scanner.utils.repository_acquisition.subprocess.run",
            return_value=SimpleNamespace(returncode=1),
        ):
            with self.assertRaisesRegex(RepositoryInputError, "Branch name is invalid"):
                validate_branch("--upload-pack=evil")

    def test_clone_uses_token_only_in_environment_and_cleanup_is_guaranteed(self):
        token = "ghp_test_only_never_a_real_credential"
        repository = validate_github_repository("https://github.com/owner/repository")
        clone_destination = None
        recorded_calls = []

        def fake_git(args, *, timeout, env):
            nonlocal clone_destination
            recorded_calls.append((list(args), dict(env)))
            if args[1] == "clone":
                clone_destination = Path(args[-1])
                clone_destination.mkdir(parents=True)
                (clone_destination / "app.py").write_text("print('source')", encoding="utf-8")
                self.assertTrue(Path(env["GIT_ASKPASS"]).is_file())
                return ""
            if args[-1] == "HEAD":
                return "a" * 40
            return "main"

        with (
            patch(
                "scanner.utils.repository_acquisition.validate_branch",
                return_value="main",
            ),
            patch(
                "scanner.utils.repository_acquisition._run_git",
                side_effect=fake_git,
            ),
        ):
            acquired = acquire_github_repository(
                repository,
                branch="main",
                token=token,
            )

        self.assertEqual(acquired.metadata["commit"], "a" * 40)
        self.assertEqual(acquired.metadata["branch"], "main")
        self.assertEqual(acquired.metadata["files_scanned"], "1")
        self.assertTrue(clone_destination.is_dir())
        for args, _ in recorded_calls:
            self.assertNotIn(token, " ".join(args))
        self.assertNotIn("@", repository.clone_url.split("://", 1)[1])
        acquired.cleanup()
        self.assertFalse(clone_destination.parent.exists())

    def test_clone_failure_removes_temporary_workspace(self):
        repository = validate_github_repository("https://github.com/owner/repository")
        destination = None

        def fail_clone(args, *, timeout, env):
            nonlocal destination
            destination = Path(args[-1])
            raise RepositoryInputError("Repository acquisition failed.")

        with (
            patch(
                "scanner.utils.repository_acquisition.validate_branch",
                return_value=None,
            ),
            patch(
                "scanner.utils.repository_acquisition._run_git",
                side_effect=fail_clone,
            ),
            self.assertRaisesRegex(RepositoryInputError, "acquisition failed"),
        ):
            acquire_github_repository(repository)
        self.assertIsNotNone(destination)
        self.assertFalse(destination.parent.exists())

    def test_repository_limits_reject_oversized_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "large.py").write_bytes(b"x" * 11)
            with patch.dict(os.environ, {"SECPROBE_SAST_MAX_FILE_BYTES": "10"}):
                with self.assertRaisesRegex(RepositoryInputError, "file larger"):
                    validate_repository_tree(root)

    def test_local_path_must_be_inside_configured_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository = root / "source"
            repository.mkdir()
            with patch.dict(
                os.environ,
                {"SECPROBE_SAST_LOCAL_ROOTS": str(root)},
            ):
                self.assertEqual(allowed_local_repository(str(repository)), repository)
                with self.assertRaisesRegex(RepositoryInputError, "outside configured"):
                    allowed_local_repository(str(Path(tempfile.gettempdir()).resolve()))

    def test_local_acquisition_copies_source_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "repo"
            source.mkdir()
            (source / "app.py").write_text("print('safe to inspect')", encoding="utf-8")
            (source / ".git").mkdir()
            (source / ".git" / "config").write_text("secret history", encoding="utf-8")
            acquired = acquire_local_repository(source)
            self.assertTrue((acquired.root / "app.py").is_file())
            self.assertFalse((acquired.root / ".git").exists())
            self.assertNotEqual(acquired.root, source)
            acquired_path = acquired.root
            acquired.cleanup()
            self.assertFalse(acquired_path.exists())

    def test_api_rejects_arbitrary_hosts_and_request_tokens(self):
        import api_server

        with patch.dict(os.environ, {"secprobe_ENTERPRISE_AUTH": "false"}):
            client = api_server.app.test_client()
            invalid_host = client.post(
                "/api/scan/repo",
                json={
                    "source_type": "github",
                    "repository": "https://evil-example.com/owner/repository",
                },
                environ_base={"REMOTE_ADDR": "127.0.0.1"},
            )
            token_request = client.post(
                "/api/scan/repo",
                json={
                    "source_type": "github",
                    "repository": "https://github.com/owner/repository",
                    "token": "do-not-leak-this",
                },
                environ_base={"REMOTE_ADDR": "127.0.0.1"},
            )
        self.assertEqual(invalid_host.status_code, 400)
        self.assertEqual(token_request.status_code, 400)
        self.assertNotIn("do-not-leak-this", token_request.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
