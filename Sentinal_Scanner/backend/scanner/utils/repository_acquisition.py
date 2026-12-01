"""Safe acquisition and validation helpers for repository SAST scans."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit


class RepositoryInputError(ValueError):
    """A repository input is invalid or exceeds the configured limits."""


@dataclass(frozen=True)
class GitHubRepository:
    clone_url: str
    canonical_url: str
    name: str


def validate_github_repository(value: str) -> GitHubRepository:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise RepositoryInputError("Enter a valid HTTPS GitHub repository URL.")
    try:
        parsed = urlsplit(value.strip())
    except ValueError as exc:
        raise RepositoryInputError("Enter a valid HTTPS GitHub repository URL.") from exc
    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise RepositoryInputError(
            "Only credential-free HTTPS URLs from github.com are supported."
        ) from exc
    if (
        parsed.scheme.lower() != "https"
        or parsed.hostname is None
        or parsed.hostname.lower() != "github.com"
        or parsed.netloc.lower() != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or explicit_port is not None
        or parsed.query
        or parsed.fragment
        or "\\" in parsed.path
        or not parsed.path.startswith("/")
        or "//" in parsed.path
    ):
        raise RepositoryInputError(
            "Only credential-free HTTPS URLs from github.com are supported."
        )

    path = parsed.path[1:]
    if path.endswith("/"):
        path = path[:-1]
    components = path.split("/") if path else []
    if len(components) != 2:
        raise RepositoryInputError("GitHub URL must identify exactly one owner and repository.")
    owner, repository = components
    if repository.lower().endswith(".git"):
        repository = repository[:-4]
    if (
        not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", owner)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", repository)
        or repository in {".", ".."}
    ):
        raise RepositoryInputError("GitHub URL contains an invalid owner or repository name.")

    name = f"{owner}/{repository}"
    canonical_url = f"https://github.com/{name}"
    return GitHubRepository(
        clone_url=f"{canonical_url}.git",
        canonical_url=canonical_url,
        name=name,
    )


def validate_branch(branch: str | None) -> str | None:
    if branch is None or branch == "":
        return None
    if (
        not isinstance(branch, str)
        or len(branch) > 255
        or branch.startswith("-")
        or any(ord(char) < 32 for char in branch)
    ):
        raise RepositoryInputError("Branch name is invalid.")
    try:
        result = subprocess.run(
            ["git", "check-ref-format", "--branch", branch],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RepositoryInputError("Git is unavailable to validate the branch.") from exc
    if result.returncode != 0:
        raise RepositoryInputError("Branch name is invalid.")
    return branch


def allowed_local_repository(path_value: str) -> Path:
    if not isinstance(path_value, str) or not path_value.strip():
        raise RepositoryInputError("A local repository path is required.")
    try:
        candidate = Path(path_value).expanduser().resolve(strict=True)
    except OSError as exc:
        raise RepositoryInputError("The local repository path does not exist.") from exc
    if not candidate.is_dir():
        raise RepositoryInputError("The local repository path must be a directory.")

    configured_roots = os.environ.get("SECPROBE_SAST_LOCAL_ROOTS", "")
    roots = []
    for value in configured_roots.split(os.pathsep):
        if not value.strip():
            continue
        try:
            roots.append(Path(value.strip()).expanduser().resolve(strict=True))
        except OSError as exc:
            raise RepositoryInputError(
                "A configured local SAST root does not exist."
            ) from exc
    if not roots:
        raise RepositoryInputError(
            "Local repository scanning is disabled; configure SECPROBE_SAST_LOCAL_ROOTS."
        )
    for root in roots:
        try:
            candidate.relative_to(root)
            return candidate
        except ValueError:
            continue
    raise RepositoryInputError("Local repository path is outside configured SAST roots.")


def _git_environment(token: str | None, askpass_path: Path | None) -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    if token and askpass_path:
        env["SECPROBE_GITHUB_TOKEN"] = token
        env["GIT_ASKPASS"] = str(askpass_path)
        env["SSH_ASKPASS"] = str(askpass_path)
    else:
        env.pop("SECPROBE_GITHUB_TOKEN", None)
    return env


def _make_askpass(directory: Path) -> Path:
    if os.name == "nt":
        helper = directory / "git-askpass.cmd"
        helper.write_text(
            '@echo off\r\n'
            'echo %SECPROBE_GITHUB_TOKEN%\r\n',
            encoding="ascii",
        )
    else:
        helper = directory / "git-askpass"
        helper.write_text(
            '#!/bin/sh\n'
            'case "$1" in\n'
            '  *sername*) printf "%s\\n" "x-access-token" ;;\n'
            '  *) printf "%s\\n" "$SECPROBE_GITHUB_TOKEN" ;;\n'
            'esac\n',
            encoding="ascii",
        )
        helper.chmod(0o700)
    return helper


def _run_git(args: list[str], *, timeout: int, env: Mapping[str, str]) -> str:
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env=dict(env),
        )
    except subprocess.TimeoutExpired as exc:
        raise RepositoryInputError("Repository acquisition timed out.") from exc
    except OSError as exc:
        raise RepositoryInputError("Git is unavailable for repository acquisition.") from exc
    if result.returncode != 0:
        raise RepositoryInputError("Repository acquisition failed; check repository access and branch.")
    return result.stdout.strip()


def _repository_limits() -> tuple[int, int, int, int]:
    def read_limit(name: str, default: int, minimum: int, maximum: int) -> int:
        try:
            value = int(os.environ.get(name, str(default)))
        except (TypeError, ValueError):
            value = default
        return max(minimum, min(value, maximum))

    return (
        read_limit("SECPROBE_SAST_MAX_REPOSITORY_BYTES", 1_073_741_824, 1, 10_737_418_240),
        read_limit("SECPROBE_SAST_MAX_REPOSITORY_FILES", 10_000, 1, 100_000),
        read_limit("SECPROBE_SAST_MAX_FILE_BYTES", 5_000_000, 1, 100_000_000),
        read_limit("SECPROBE_SAST_MAX_CLONE_SECONDS", 120, 1, 900),
    )


def validate_repository_tree(root: Path) -> tuple[int, int]:
    max_bytes, max_files, max_file_bytes, _ = _repository_limits()
    total_bytes = 0
    total_files = 0
    root = root.resolve(strict=True)

    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        directories[:] = [
            name for name in directories
            if name != ".git"
            and not (current_path / name).is_symlink()
        ]
        for name in files:
            candidate = current_path / name
            if candidate.is_symlink():
                continue
            try:
                size = candidate.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            total_files += 1
            total_bytes += size
            if total_files > max_files:
                raise RepositoryInputError("Repository exceeds the configured file-count limit.")
            if size > max_file_bytes:
                raise RepositoryInputError("Repository contains a file larger than the configured limit.")
            if total_bytes > max_bytes:
                raise RepositoryInputError("Repository exceeds the configured size limit.")
    return total_files, total_bytes


@dataclass
class AcquiredRepository:
    root: Path
    temporary_directory: tempfile.TemporaryDirectory[str] | None
    metadata: dict[str, str]

    def cleanup(self) -> None:
        if self.temporary_directory is not None:
            self.temporary_directory.cleanup()
            self.temporary_directory = None


def acquire_github_repository(
    repository: GitHubRepository,
    *,
    branch: str | None = None,
    token: str | None = None,
) -> AcquiredRepository:
    if token and (not isinstance(token, str) or any(ord(char) < 32 for char in token)):
        raise RepositoryInputError("Configured GitHub token is invalid.")
    branch = validate_branch(branch)
    temporary = tempfile.TemporaryDirectory(prefix="secprobe-sast-")
    parent = Path(temporary.name)
    checkout = parent / "repository"
    askpass = _make_askpass(parent) if token else None
    _, _, _, clone_timeout = _repository_limits()
    global_git_config = parent / "empty-gitconfig"
    global_git_config.write_text("", encoding="utf-8")
    command = ["git", "clone", "--depth", "1", "--single-branch"]
    if branch:
        command.extend(["--branch", branch])
    command.extend([repository.clone_url, str(checkout)])
    try:
        git_env = _git_environment(token, askpass)
        git_env["GIT_CONFIG_GLOBAL"] = str(global_git_config)
        _run_git(
            command,
            timeout=clone_timeout,
            env=git_env,
        )
        files, size = validate_repository_tree(checkout)
        rev_parse_env = _git_environment(None, None)
        rev_parse_env["GIT_CONFIG_GLOBAL"] = str(global_git_config)
        commit = _run_git(
            ["git", "-C", str(checkout), "rev-parse", "HEAD"],
            timeout=10,
            env=rev_parse_env,
        )
        actual_branch = _run_git(
            ["git", "-C", str(checkout), "branch", "--show-current"],
            timeout=10,
            env=rev_parse_env,
        )
        if askpass:
            askpass.unlink(missing_ok=True)
        return AcquiredRepository(
            root=checkout,
            temporary_directory=temporary,
            metadata={
                "source_type": "github",
                "repository_url": repository.canonical_url,
                "repository": repository.name,
                "branch": actual_branch or branch or "",
                "commit": commit,
                "files_scanned": str(files),
                "repository_size_bytes": str(size),
            },
        )
    except Exception:
        temporary.cleanup()
        raise


def local_repository_metadata(root: Path) -> dict[str, str]:
    files, size = validate_repository_tree(root)
    return {
        "source_type": "local",
        "repository_url": "",
        "repository": root.name,
        "branch": "",
        "commit": "",
        "files_scanned": str(files),
        "repository_size_bytes": str(size),
    }


def acquire_local_repository(root: Path) -> AcquiredRepository:
    metadata = local_repository_metadata(root)
    temporary = tempfile.TemporaryDirectory(prefix="secprobe-sast-local-")
    checkout = Path(temporary.name) / "repository"
    source_root = root.resolve(strict=True)
    checkout.mkdir()
    try:
        for current, directories, files in os.walk(
            source_root,
            topdown=True,
            followlinks=False,
        ):
            current_path = Path(current)
            relative = current_path.relative_to(source_root)
            destination = checkout / relative
            destination.mkdir(parents=True, exist_ok=True)
            directories[:] = [
                name for name in directories
                if name != ".git" and not (current_path / name).is_symlink()
            ]
            for name in files:
                source = current_path / name
                if source.is_symlink():
                    continue
                target = destination / name
                shutil.copyfile(source, target)
        return AcquiredRepository(
            root=checkout,
            temporary_directory=temporary,
            metadata=metadata,
        )
    except Exception:
        temporary.cleanup()
        raise


def configure_local_repository_roots(paths: list[str]) -> None:
    """Small helper for tests and local tooling; production uses environment configuration."""
    os.environ["SECPROBE_SAST_LOCAL_ROOTS"] = os.pathsep.join(paths)


def git_available() -> bool:
    return shutil.which("git") is not None
