"""Safe ProjectDiscovery Nuclei integration.

This adapter shells out to a local `nuclei` binary, captures JSONL output,
and converts matches into SecProbe A canonical findings. It keeps safety defaults
conservative: no template auto-update, bounded runtime, safe tag exclusions,
and sanitized evidence only.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List
from urllib.parse import parse_qsl, urlparse

from scanner.core.models import EvidenceArtifact, Finding, stable_hash
from scanner.integrations.nuclei_manager import find_any_nuclei_binary, managed_template_dir
from scanner.integrations.nuclei_policy import (
    effective_exclude_tags,
    normalize_policy_profile,
    validate_policy_acknowledgement,
)
from scanner.security.target_policy import TargetPolicyError, validate_http_target
from scanner.utils.redaction import redact, redact_text


DEFAULT_SEVERITIES = ["critical", "high", "medium", "low", "info"]
MAX_NUCLEI_OUTPUT_BYTES = 10 * 1024 * 1024
MAX_NUCLEI_ERROR_BYTES = 64 * 1024
MAX_NUCLEI_ERROR_SUMMARY_CHARS = 500
SEVERITY_CONFIDENCE = {
    "critical": 95,
    "high": 88,
    "medium": 72,
    "low": 50,
    "info": 30,
}


async def _read_bounded(
    stream: asyncio.StreamReader,
    limit: int,
) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    size = 0
    exceeded = False
    while chunk := await stream.read(64 * 1024):
        remaining = max(0, limit - size)
        if remaining:
            chunks.append(chunk[:remaining])
            size += min(len(chunk), remaining)
        if len(chunk) > remaining:
            exceeded = True
    return b"".join(chunks), exceeded


@dataclass
class NucleiRunConfig:
    scan_id: str
    targets: List[str]
    target_base_url: str = ""
    templates: List[str] = field(default_factory=list)
    severity: List[str] = field(default_factory=lambda: list(DEFAULT_SEVERITIES))
    tags: List[str] = field(default_factory=list)
    exclude_tags: List[str] = field(default_factory=list)
    rate_limit: int = 5
    concurrency: int = 10
    timeout: int = 5
    retries: int = 0
    process_timeout: int = 120
    safe_templates_only: bool = True
    nuclei_binary: str = ""
    policy_profile: str = "safe"
    policy_acknowledged: bool = False
    safety_mode: str = "safe"
    allow_private_targets: bool = False

    def __post_init__(self) -> None:
        self.targets = normalize_targets(self.targets)
        self.templates = _clean_list(self.templates)
        if not self.templates:
            template_dir = managed_template_dir()
            try:
                if template_dir.is_dir() and (
                    next(template_dir.rglob("*.yaml"), None) is not None
                    or next(template_dir.rglob("*.yml"), None) is not None
                ):
                    self.templates = [str(template_dir)]
            except OSError:
                pass
        self.severity = [item.lower() for item in _clean_list(self.severity)] or list(DEFAULT_SEVERITIES)
        self.tags = _clean_list(self.tags)
        self.exclude_tags = _clean_list(self.exclude_tags)
        self.rate_limit = max(1, min(int(self.rate_limit or 5), 100))
        self.concurrency = max(1, min(int(self.concurrency or 10), 50))
        self.timeout = max(1, min(int(self.timeout or 5), 60))
        self.retries = max(0, min(int(self.retries or 0), 3))
        self.process_timeout = max(10, min(int(self.process_timeout or 120), 900))
        self.policy_profile = normalize_policy_profile(
            self.policy_profile,
            allow_intrusive=not self.safe_templates_only,
        )
        if self.policy_profile == "safe":
            self.safe_templates_only = True


@dataclass
class NucleiRunResult:
    scan_id: str
    available: bool
    command: List[str] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)
    raw_count: int = 0
    findings: List[Finding] = field(default_factory=list)
    evidence: List[EvidenceArtifact] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    skipped_lines: int = 0
    returncode: int = 0
    status: str = ""
    stderr_summary: str = ""

    def __post_init__(self) -> None:
        self.stderr_summary = _nuclei_stderr_summary(
            self.stderr_summary or "\n".join(self.errors),
            self.targets,
        )
        self.status = _nuclei_result_status(
            self.returncode,
            self.available,
            self.stderr_summary,
            self.errors,
        )
        self.errors = [
            _nuclei_stderr_summary(str(error), self.targets)
            for error in self.errors
        ]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["findings"] = [finding.to_dict() for finding in self.findings]
        data["evidence"] = [artifact.to_dict() for artifact in self.evidence]
        return redact(data)


def _nuclei_stderr_summary(stderr: str, targets: Iterable[str]) -> str:
    summary = str(redact_text(stderr or "")).replace("\r", " ").replace("\n", " ")
    for target in targets:
        if target:
            summary = summary.replace(str(target), "[TARGET]")
    summary = " ".join(summary.split())
    return summary[:MAX_NUCLEI_ERROR_SUMMARY_CHARS]


def _nuclei_result_status(
    returncode: int,
    available: bool,
    stderr_summary: str,
    errors: Iterable[str],
) -> str:
    if not available or returncode == 127:
        return "missing_executable"
    if returncode == 124:
        return "timeout"
    diagnostic = " ".join((stderr_summary, *map(str, errors))).lower()
    if returncode == 126 and any(
        marker in diagnostic
        for marker in ("target blocked", "no valid http", "out of scope")
    ):
        return "blocked"
    if returncode not in (0,):
        if any(marker in diagnostic for marker in (
            "unknown flag",
            "invalid argument",
            "failed to parse",
            "failed to load",
            "could not load",
            "no templates provided",
            "no nuclei templates are installed or configured",
            "template not found",
            "invalid template",
            "invalid config",
            "configuration error",
        )):
            return "configuration_error"
        return "scan_failed"
    return "completed"


class NucleiAdapter:
    def __init__(self, binary: str = ""):
        self.binary = (
            binary
            or os.environ.get("NUCLEI_BINARY", "").strip()
            or find_nuclei_binary()
        )

    @property
    def available(self) -> bool:
        return bool(self.binary)

    def build_command(self, config: NucleiRunConfig, target_file: str) -> List[str]:
        binary = config.nuclei_binary or self.binary
        if not binary:
            raise FileNotFoundError("Nuclei binary not found. Install nuclei and ensure it is on PATH.")
        valid_policy, message = validate_policy_acknowledgement(
            config.policy_profile,
            config.policy_acknowledged,
        )
        if not valid_policy:
            raise PermissionError(message)
        if not config.templates:
            raise ValueError(
                "No Nuclei templates are installed or configured. "
                "Install or update templates from the Nuclei integration settings."
            )

        command = [
            binary,
            "-list",
            target_file,
            "-jsonl",
            "-silent",
            "-no-color",
            "-duc",
            "-rate-limit",
            str(config.rate_limit),
            "-c",
            str(config.concurrency),
            "-timeout",
            str(config.timeout),
            "-retries",
            str(config.retries),
        ]
        if config.severity:
            command.extend(["-severity", ",".join(config.severity)])
        for template in config.templates:
            command.extend(["-t", template])
        if config.tags:
            command.extend(["-tags", ",".join(config.tags)])
        exclude_tags = effective_exclude_tags(
            policy_profile=config.policy_profile,
            user_exclude_tags=config.exclude_tags,
        )
        if exclude_tags:
            command.extend(["-exclude-tags", ",".join(exclude_tags)])
        return command

    async def run_async(self, config: NucleiRunConfig) -> NucleiRunResult:
        """Run Nuclei without blocking the scan event loop."""
        if not self.available and not config.nuclei_binary:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=False,
                targets=config.targets,
                errors=["Nuclei is not installed or is not available in PATH."],
                returncode=127,
            )
        if not config.templates:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=True,
                targets=config.targets,
                errors=[
                    "No Nuclei templates are installed or configured. "
                    "Install or update templates from the Nuclei integration settings."
                ],
                returncode=2,
            )
        if not config.targets:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=self.available,
                targets=[],
                errors=["No valid http(s) targets were provided to Nuclei."],
                returncode=126,
            )

        try:
            for target in config.targets:
                validate_http_target(
                    target,
                    safety_mode=config.safety_mode or config.policy_profile,
                    allow_private_targets=config.allow_private_targets,
                )
        except TargetPolicyError as exc:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=self.available,
                targets=config.targets,
                errors=[f"Nuclei target blocked: {exc}"],
                returncode=126,
            )

        target_file = ""
        command: List[str] = []
        process: asyncio.subprocess.Process | None = None
        stdout_task: asyncio.Task[tuple[bytes, bool]] | None = None
        stderr_task: asyncio.Task[tuple[bytes, bool]] | None = None
        wait_task: asyncio.Task[int] | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", suffix=".txt", delete=False
            ) as target_handle:
                target_file = target_handle.name
                target_handle.writelines(f"{target}\n" for target in config.targets)

            command = self.build_command(config, target_file)
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={**os.environ, "NO_COLOR": "true"},
                limit=1024 * 1024,
            )
            if process.stdout is None or process.stderr is None:
                raise OSError("Nuclei stdout/stderr pipes could not be opened.")
            stdout_task = asyncio.create_task(
                _read_bounded(process.stdout, MAX_NUCLEI_OUTPUT_BYTES)
            )
            stderr_task = asyncio.create_task(
                _read_bounded(process.stderr, MAX_NUCLEI_ERROR_BYTES)
            )
            wait_task = asyncio.create_task(process.wait())
            (stdout, output_exceeded), (stderr, _), returncode = await asyncio.wait_for(
                asyncio.gather(stdout_task, stderr_task, wait_task),
                timeout=config.process_timeout,
            )
        except PermissionError as exc:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=True,
                targets=config.targets,
                errors=[str(exc)],
                returncode=126,
            )
        except (OSError, FileNotFoundError) as exc:
            if process is not None and process.returncode is None:
                process.kill()
                await process.wait()
            for task in (stdout_task, stderr_task):
                if task is not None and not task.done():
                    task.cancel()
            await asyncio.gather(
                *(task for task in (stdout_task, stderr_task) if task is not None),
                return_exceptions=True,
            )
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=False,
                command=safe_command(command),
                targets=config.targets,
                errors=[f"Nuclei could not be started: {exc}"],
                returncode=127,
            )
        except asyncio.TimeoutError:
            if process is not None and process.returncode is None:
                process.kill()
                await process.wait()
            for task in (stdout_task, stderr_task):
                if task is not None and not task.done():
                    task.cancel()
            await asyncio.gather(
                *(task for task in (stdout_task, stderr_task) if task is not None),
                return_exceptions=True,
            )
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=True,
                command=safe_command(command),
                targets=config.targets,
                errors=[f"Nuclei timed out after {config.process_timeout}s"],
                returncode=124,
            )
        except asyncio.CancelledError:
            if process is not None and process.returncode is None:
                process.kill()
                await process.wait()
            for task in (stdout_task, stderr_task):
                if task is not None and not task.done():
                    task.cancel()
            await asyncio.gather(
                *(task for task in (stdout_task, stderr_task) if task is not None),
                return_exceptions=True,
            )
            raise
        finally:
            if target_file:
                try:
                    os.remove(target_file)
                except OSError:
                    pass

        if output_exceeded:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=True,
                command=safe_command(command),
                targets=config.targets,
                errors=[
                    "Nuclei JSONL output exceeded the 10 MiB per-scan limit; "
                    "reduce target scope or template severity."
                ],
                returncode=125,
            )

        output = stdout.decode("utf-8", errors="replace")
        error_output = stderr.decode("utf-8", errors="replace")
        raw_results, skipped = parse_jsonl(output)
        findings: List[Finding] = []
        evidence: List[EvidenceArtifact] = []
        run_id = "nuclei_" + stable_hash(
            config.scan_id, config.targets, config.templates, length=16
        )
        for raw in raw_results:
            finding = finding_from_nuclei(raw, config)
            findings.append(finding)
            evidence.append(evidence_from_nuclei(raw, finding, run_id))

        stderr_summary = _nuclei_stderr_summary(error_output, config.targets)
        errors = []
        if returncode != 0:
            errors.append(
                stderr_summary
                or f"Nuclei exited with status {returncode} without diagnostic output."
            )
        return NucleiRunResult(
            scan_id=config.scan_id,
            available=True,
            command=safe_command(command),
            targets=config.targets,
            raw_count=len(raw_results),
            findings=findings,
            evidence=evidence,
            errors=[item for item in errors if item],
            skipped_lines=skipped,
            returncode=returncode or 0,
            stderr_summary=stderr_summary,
        )

    def run(self, config: NucleiRunConfig) -> NucleiRunResult:
        if not self.available and not config.nuclei_binary:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=False,
                targets=config.targets,
                errors=["Nuclei binary not found. Install nuclei and ensure it is on PATH."],
            )
        if not config.targets:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=self.available,
                targets=[],
                errors=["No valid http(s) targets were provided to Nuclei."],
            )

        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as target_handle:
            for target in config.targets:
                target_handle.write(target + "\n")
            target_file = target_handle.name

        command: List[str] = []
        try:
            command = self.build_command(config, target_file)
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=config.process_timeout,
                env={**os.environ, "NO_COLOR": "true"},
            )
        except PermissionError as exc:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=True,
                command=[],
                targets=config.targets,
                errors=[str(exc)],
                returncode=126,
            )
        except OSError as exc:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=False,
                command=safe_command(command),
                targets=config.targets,
                errors=[f"Nuclei could not be started: {exc}"],
                returncode=127,
            )
        except subprocess.TimeoutExpired:
            return NucleiRunResult(
                scan_id=config.scan_id,
                available=True,
                command=safe_command(command),
                targets=config.targets,
                errors=[f"Nuclei timed out after {config.process_timeout}s"],
                returncode=124,
            )
        finally:
            try:
                os.remove(target_file)
            except OSError:
                pass

        raw_results, skipped = parse_jsonl(completed.stdout)
        findings: List[Finding] = []
        evidence: List[EvidenceArtifact] = []
        run_id = "nuclei_" + stable_hash(config.scan_id, config.targets, config.templates, length=16)
        for raw in raw_results:
            finding = finding_from_nuclei(raw, config)
            findings.append(finding)
            evidence.append(evidence_from_nuclei(raw, finding, run_id))

        stderr_summary = _nuclei_stderr_summary(
            completed.stderr or "",
            config.targets,
        )
        errors = []
        if completed.returncode != 0:
            errors.append(
                stderr_summary
                or (
                    f"Nuclei exited with status {completed.returncode} "
                    "without diagnostic output."
                )
            )

        return NucleiRunResult(
            scan_id=config.scan_id,
            available=True,
            command=safe_command(command),
            targets=config.targets,
            raw_count=len(raw_results),
            findings=findings,
            evidence=evidence,
            errors=[item for item in errors if item],
            skipped_lines=skipped,
            returncode=completed.returncode,
            stderr_summary=stderr_summary,
        )


def find_nuclei_binary() -> str:
    return find_any_nuclei_binary()


def normalize_targets(values: Iterable[Any]) -> List[str]:
    seen = set()
    output: List[str] = []
    for value in values or []:
        text = str(value or "").strip()
        if not text:
            continue
        parsed = urlparse(text)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            continue
        normalized = parsed._replace(fragment="").geturl()
        if normalized not in seen:
            seen.add(normalized)
            output.append(normalized)
    return output


def parse_jsonl(output: str) -> tuple[List[Dict[str, Any]], int]:
    results: List[Dict[str, Any]] = []
    skipped = 0
    for line in (output or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if isinstance(item, dict):
            results.append(item)
        else:
            skipped += 1
    return results, skipped


def finding_from_nuclei(raw: Dict[str, Any], config: NucleiRunConfig) -> Finding:
    info = dict(raw.get("info") or {})
    classification = dict(info.get("classification") or {})
    template_id = str(raw.get("template-id") or raw.get("templateID") or raw.get("id") or "nuclei")
    matched_at = str(raw.get("matched-at") or raw.get("matched") or raw.get("host") or config.target_base_url)
    severity = str(info.get("severity") or raw.get("severity") or "info").lower()
    extracted = raw.get("extracted-results") or raw.get("extractor-results") or []
    template_name = str(info.get("name") or template_id)
    template_author = _as_list(info.get("author"))
    tags = _as_list(info.get("tags"))
    cve_ids = _as_list(classification.get("cve-id") or classification.get("cve"))
    cwe_ids = _as_list(classification.get("cwe-id") or classification.get("cwe"))
    references = _as_list(info.get("reference") or info.get("references"))
    references.extend([f"https://nuclei.projectdiscovery.io/templates/{template_id}"])
    references.extend([f"https://nvd.nist.gov/vuln/detail/{cve}" for cve in cve_ids if str(cve).upper().startswith("CVE-")])
    evidence = (
        f"Nuclei template {template_id} matched {matched_at}. "
        f"Severity: {severity}. "
        f"Matcher: {raw.get('matcher-name') or raw.get('matcher-status') or 'default'}. "
        f"Extracted: {redact_text(json.dumps(extracted, default=str)[:500])}"
    )
    vuln_type = _vulnerability_type(
        template_id=template_id,
        template_name=template_name,
        tags=tags,
        has_cve=bool(cve_ids),
    )
    query_parameters = [
        name for name, _ in parse_qsl(urlparse(matched_at).query, keep_blank_values=True)
    ]
    parameter = str(
        raw.get("parameter-name")
        or raw.get("parameter")
        or (query_parameters[0] if query_parameters else "")
    )
    nuclei_metadata = {
        "template_id": template_id,
        "template_name": template_name,
        "template_author": template_author,
        "tags": tags,
        "matched_at": matched_at,
        "matcher_name": raw.get("matcher-name") or raw.get("matcher-status") or "",
        "extracted_results": extracted[:20] if isinstance(extracted, list) else [extracted],
        "request": _redacted_excerpt(raw.get("request")),
        "response": _redacted_excerpt(raw.get("response")),
        "curl_command": _redacted_excerpt(raw.get("curl-command")),
        "cve_ids": cve_ids,
    }
    return Finding.from_legacy(
        {
            "type": vuln_type,
            "title": template_name,
            "url": matched_at,
            "method": str(raw.get("method") or "GET"),
            "param": parameter,
            "severity": severity,
            "confidence": SEVERITY_CONFIDENCE.get(severity, 60),
            "evidence": evidence,
            "source": "nuclei",
            "source_engine": "nuclei",
            "evidence_type": "nuclei",
            "cwe": ", ".join(str(item) for item in cwe_ids),
            "cvss_score": classification.get("cvss-score"),
            "cvss_vector": str(classification.get("cvss-vector") or ""),
            "references": sorted(set(str(item) for item in references if item)),
            "remediation": str(info.get("remediation") or ""),
            "metadata": {"nuclei": nuclei_metadata},
            "cve_id": cve_ids[0] if cve_ids else "",
        },
        target_url=config.target_base_url or matched_at,
        scan_id=config.scan_id,
        auth_role="nuclei",
        discovery_method="nuclei",
    )


def evidence_from_nuclei(raw: Dict[str, Any], finding: Finding, run_id: str) -> EvidenceArtifact:
    info = dict(raw.get("info") or {})
    excerpt = {
        "template_id": raw.get("template-id") or raw.get("id"),
        "template_path": raw.get("template-path"),
        "matcher": raw.get("matcher-name") or raw.get("matcher-status"),
        "matched_at": raw.get("matched-at") or raw.get("host"),
        "severity": info.get("severity"),
        "extracted_results": raw.get("extracted-results") or raw.get("extractor-results") or [],
    }
    return EvidenceArtifact(
        artifact_id="",
        finding_id=finding.finding_id,
        task_id=run_id,
        artifact_type="log",
        inline_excerpt=redact_text(json.dumps(excerpt, sort_keys=True, default=str)),
        redactions_applied=["headers", "tokens", "cookies", "extracted_results"],
    )


def _vulnerability_type(
    *,
    template_id: str,
    template_name: str,
    tags: List[Any],
    has_cve: bool,
) -> str:
    if has_cve:
        return "vulnerable-component"
    text = " ".join([template_id, template_name, *(str(tag) for tag in tags)]).lower()
    patterns = (
        (r"(^|[^a-z0-9])(?:xss|cross-site[-_ ]scripting)([^a-z0-9]|$)", "xss"),
        (r"(^|[^a-z0-9])(?:sqli|sql[-_ ]injection)([^a-z0-9]|$)", "sqli"),
        (r"(^|[^a-z0-9])ssrf([^a-z0-9]|$)", "ssrf"),
        (r"(^|[^a-z0-9])ssti([^a-z0-9]|$)", "ssti"),
        (r"(^|[^a-z0-9])xxe([^a-z0-9]|$)", "xxe"),
        (r"(^|[^a-z0-9])(?:cmdi|command[-_ ]injection|os[-_ ]command)([^a-z0-9]|$)", "command-injection"),
        (r"(^|[^a-z0-9])idor([^a-z0-9]|$)", "idor"),
        (r"(^|[^a-z0-9])csrf([^a-z0-9]|$)", "csrf"),
        (r"(^|[^a-z0-9])open[-_ ]redirect([^a-z0-9]|$)", "open-redirect"),
        (r"(^|[^a-z0-9])(?:path[-_ ]traversal|directory[-_ ]traversal|lfi)([^a-z0-9]|$)", "path-traversal"),
    )
    import re

    for pattern, vuln_type in patterns:
        if re.search(pattern, text):
            return vuln_type
    name = template_name.lower()
    slug = "".join(char if char.isalnum() else "-" for char in name)
    slug = "-".join(part for part in slug.split("-") if part)
    return f"nuclei-{slug[:80]}" if slug else "nuclei-finding"


def _redacted_excerpt(value: Any, limit: int = 4000) -> str:
    if value in (None, ""):
        return ""
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return str(redact_text(text))[:limit]


def safe_command(command: List[str]) -> List[str]:
    safe: List[str] = []
    skip_next = False
    for item in command:
        if skip_next:
            safe.append("<file>")
            skip_next = False
            continue
        safe.append(item)
        if item in {"-list"}:
            skip_next = True
    return safe


def _clean_list(values: Iterable[Any]) -> List[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = values.replace("\n", ",").split(",")
    return [str(item).strip() for item in values if str(item).strip()]


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]
