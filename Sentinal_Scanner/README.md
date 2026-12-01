# Sentinal X (SecProbe A)

Sentinal X (the SecProbe A scanner engine/package) is an authorized web and API security assessment platform. Its
backend uses the integrated scanner modules and existing orchestration;
normalizes and deduplicates findings; calculates deterministic risk using the
Risk Engine; stores results; and exposes them through the CLI, API, reports,
and React command center.

Only scan systems you own or are explicitly authorized to assess. Safe target
policy, SSRF validation, upload validation, rate limiting, and Nuclei template
trust controls are part of the product boundary and should not be bypassed.

## Objectives and technology stack

The project provides a demonstrable workflow for discovering, normalizing,
reviewing, and reporting web/API security findings. It is intended to support
defensive assessment and remediation prioritization, not to certify security
or replace a manual penetration test.

- Backend: Python 3.9–3.14, Flask/Flask-SocketIO, Pydantic, SQLite, and the
  existing scanner/orchestration modules.
- Frontend: React, TypeScript, Vite, and Tailwind CSS.
- Reporting and exports: ReportLab PDF, JSON, SARIF, and JUnit.
- Optional integrations: Playwright, Nuclei, Semgrep, Gemini, and local Ollama.

The application is split across the `backend/` scanner and API, `cli/`
command-line interface, `frontend/` dashboard, `tests/`, and `docs/`.

## Architecture

```text
CLI / React UI / API
  -> target policy and request validation
  -> existing scan orchestration and browser discovery
  -> selected scanner modules and optional Nuclei
  -> canonical Finding normalization and deduplication
  -> Risk Engine
  -> storage
  -> JSON / PDF / SARIF / JUnit / API / frontend
```

The scanner and Risk Engine remain authoritative. The optional AI Security
Analyst is advisory and cannot alter severity, CVSS, risk, priority, identity,
or occurrence data. See [Architecture](docs/ARCHITECTURE.md) and
[Risk Engine](docs/RISK_ENGINE.md).

## Features

- DAST profiles: `quick`, `standard`, `deep`, `api`, and `full`
- Existing Playwright-based SPA discovery and DOM XSS checks
- OpenAPI, Postman, HAR, GraphQL, and WebSocket API scanning
- API workflow/sequence execution where configured
- Optional Nuclei integration using the existing safe execution policy
- Explicit repository/SAST path, including optional Semgrep
- Canonical finding deduplication, evidence, Risk Engine assessment, and
  evidence-supported attack paths
- JSON and PDF scan reports; SARIF and JUnit export; deterministic CI gate
- React command center with backend-backed scan, finding, risk, attack-path,
  report, AI, and Nuclei views
- Optional Gemini or local Ollama AI Security Analyst with a backend-backed
  runtime enable/disable control

## Installation

### Requirements

- Python `>=3.9,<3.15` (as declared in `pyproject.toml`); Python 3.14.10 was
  verified for this Windows setup. Python 3.15 is not supported.
- Node.js 22.12 or newer for the Vite 8 frontend; Node.js 26.13.0 was verified.
- pnpm to install frontend dependencies from the committed lockfile. If it is
  not installed, run `npm install --global pnpm`.

From the project root, create and activate a virtual environment once. Reuse an
existing `.venv` rather than recreating it if it contains dependencies you need:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .

Set-Location frontend
pnpm install --frozen-lockfile
Set-Location ..
```

For local configuration, copy `.env.example` to `.env` only if you need to
change the shared API port; the default is `5001`. Copy
`backend/.env.example` to `backend/.env` for backend-specific settings. The API
loads the project-root `.env` first and then `backend/.env`. Both local files
are ignored by `.gitignore`; keep API keys and other secrets in the backend
environment, never in `VITE_*` settings.

Start both services from the project root:

```powershell
.\dev.ps1
```

If the local PowerShell execution policy blocks this script, do not change the
policy just for startup; use the separate-service commands below.

The script uses `SECPROBE_PYTHON` when set, otherwise the project `.venv`, and
then the newest installed Python version within the supported range. The API
health check is `http://127.0.0.1:5001/health`, and the UI is served at
`http://127.0.0.1:8443/`.

To run either service separately, use separate PowerShell terminals. From the
project root, start the backend with:

```powershell
Set-Location backend
..\.venv\Scripts\python.exe .\api_server.py
```

In another terminal, start the frontend from the project root with:

```powershell
Set-Location frontend
npm.cmd run dev -- --host 127.0.0.1
```

The frontend uses the Vite same-origin proxy for local development, so it works
with either HTTP or HTTPS frontend preview URLs. A `VITE_API_URL` override is
available for alternate deployments. Do not put
provider credentials or other secrets in `VITE_*` variables: Vite embeds those
values in the browser bundle.

## CLI

Install the editable package to expose `secprobe`, or run `python -m cli`.

```text
secprobe --help
secprobe version
secprobe scan https://authorized.example --profile standard --json-output scan.json
secprobe api scan https://authorized.example --openapi api.yaml --profile api
secprobe sast --repo https://github.com/owner/repository --branch main
secprobe sast --local C:\src\repository
secprobe scans
secprobe findings <scan_id>
secprobe risk <scan_id>
secprobe attack-paths <scan_id>
secprobe report <scan_id> --format json
secprobe report <scan_id> --format pdf
secprobe report <scan_id> --format sarif --output results.sarif
secprobe report <scan_id> --format junit --output results.junit.xml
secprobe gate <scan_id> --fail-on high --min-security-score 80
```

The CLI uses the same backend scanner and storage. Exit codes are `0` for
success/pass, `1` for a security gate failure, `2` for configuration or usage
errors, and `3` for scanner or infrastructure failure.

Repository SAST uses the existing backend analyzers. Public GitHub repositories
can be scanned directly; private repositories use the server-side
`SECPROBE_GITHUB_TOKEN` setting in `backend/.env`. Do not send GitHub tokens
from the browser or include them in repository URLs. Local repository scanning
is denied unless `SECPROBE_SAST_LOCAL_ROOTS` in `backend/.env` explicitly
allow-lists the source directory. Repository sources are treated as untrusted
data and are not executed.

See [CLI_README.md](CLI_README.md) and [CI/CD](docs/CI_CD.md).

## Profiles and modes

| Profile | Intended coverage |
|---|---|
| `quick` | Lightweight DAST checks |
| `standard` | Normal DAST checks |
| `deep` | Deeper discovery, browser and DOM checks |
| `api` | API/import-focused coverage |
| `full` | Broader applicable DAST and optional advanced checks |

The existing repository scan endpoint is the explicit SAST path; static
analysis is not silently added to ordinary DAST. See
[Scanning Profiles](docs/SCANNING_PROFILES.md) and
[API Security](docs/API_SECURITY.md).

## Risk, reporting, and AI

The deterministic Risk Engine calculates finding risk and the Security Score
from normalized findings. The UI and gate consume those backend values; they
do not implement a second scoring formula.

Findings are consolidated by issue identity. Grouped findings retain affected
URLs and occurrence counts; occurrence totals are not presented as additional
unique vulnerabilities. Validation state is separate from technical severity,
CVSS, and business risk. Missing or ambiguous validation is marked for review,
not silently promoted to confirmed. CVSS remains unassessed unless a score and
its vector are usable and consistent.

JSON/PDF reports are generated by the scan pipeline. SARIF and JUnit can be
exported from canonical stored findings using either the CLI or API. Reports
redact secret-like values and distinguish unavailable evidence rather than
fabricating it. OWASP coverage is derived from recorded module execution and
finding evidence; “No Findings Detected” is not a compliance determination.
No automated scan result represents regulatory compliance or certification.

The AI Security Analyst uses local Ollama by default. AI remains advisory: it
cannot change scanner findings or risk facts, and analysis failures never stop
scanning or report generation. Only sanitized, bounded assessment evidence is
sent to the local model. Gemini remains optional and is never selected unless
`AI_PROVIDER=gemini` is explicitly configured. See
[AI Security Analyst](docs/AI_SECURITY_ANALYST.md).

### Local Ollama setup (Windows)

Install Ollama from the [official Windows download](https://ollama.com/download/windows)
or with WinGet:

```powershell
winget install --id Ollama.Ollama --exact --source winget
```

Open a new PowerShell terminal after installation, then download the configured
model:

```powershell
ollama pull qwen3:4b-instruct-2507-q4_K_M
ollama list
```

The local API URL is `http://localhost:11434`. Verify that Ollama is running
and the model is available:

```powershell
Invoke-RestMethod -Uri http://localhost:11434/api/tags |
    ConvertTo-Json -Depth 4
```

Set these backend-only values in `backend/.env` (the provided
`backend/.env.example` contains the same local defaults). Ollama does not need
an API key:

```text
SECPROBE_AI_ENABLED=true
AI_PROVIDER=ollama
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=qwen3:4b-instruct-2507-q4_K_M
OLLAMA_NUM_CTX=4096
SECPROBE_AI_MAX_OUTPUT_TOKENS=384
SECPROBE_AI_TEMPERATURE=0.2
SECPROBE_AI_TIMEOUT_SECONDS=120
OLLAMA_KEEP_ALIVE=5m
SECPROBE_AI_AUTO_ANALYZE=false
```

Restart the backend after changing `backend/.env`. Start the application from
the project root with `.\dev.ps1`; see the startup section above for the
separate backend and frontend commands. The AI Analyst page reports the
provider/model and has a **Test connection** action which checks the local API
and configured model.

Troubleshooting:

- If the `ollama` command is not recognized, open a new terminal or invoke
  `"$env:LOCALAPPDATA\Programs\Ollama\ollama.exe"` directly.
- If the connection test reports Ollama unavailable, start the Ollama
  application and retry `GET /api/tags`.
- If the model is missing, run the `ollama pull` command above and test again.
- Ollama can run offline after the model is downloaded. Initial installation
  and model download require internet access.

AI output can be incomplete or incorrect and requires human review. The
analyst uses recorded assessment evidence only, treats website content as
untrusted, redacts sensitive values, and does not execute scanners or tools.
It cannot confirm unverified findings, invent CVSS values, or replace a
security assessment. No assessment evidence is sent to Gemini unless an
administrator explicitly switches providers and configures that external
integration.

## Safe scanning

Use the safe mode by default. Private-target access is not enabled by the
frontend or CI examples. Only use a lab/private-target override where the
existing authorization policy explicitly permits it. Uploaded API definitions
and imported URLs are validated against the scan target and outbound policy.
Keep credentials and API keys in backend environment configuration, do not
commit `.env` files, and do not expose secrets through frontend `VITE_*`
settings.

## Assessment methodology and limitations

Assessments use the existing configured discovery and scanner modules for the
selected profile. Module execution telemetry determines whether OWASP checks
are completed, partial, skipped, failed, or unperformed. Findings should be
triaged against their redacted evidence and validation state before remediation
or risk decisions. A missing finding is not proof that a weakness is absent.

Automated checks may miss business-logic and authorization flaws, and can
produce suspected results that need analyst validation. Coverage depends on
target availability, authentication, rate limiting, scan profile, and module
prerequisites. Cloud exposure and gRPC coverage remain partial as noted below.
Use only authorized systems and controlled local fixtures for demonstrations.

## Development and verification

```powershell
python -m pytest
Set-Location frontend
npm run test:workflow
npm run build
```

Keep test claims tied to the exact commands and environment used. In particular,
browser-based tests may depend on local Omen and Windows
subprocess support.

## Future enhancements

- Broaden validated local-fixture coverage for API/authenticated workflows.
- Expand OWASP category mappings only when scanner execution evidence supports
  them.
- Continue improving review workflows and report accessibility without
  fabricating evidence or risk scores.

## Module inventory and limitations

The current inventory documents 35 executable migrated modules: 29 integrated,
2 partial, and 4 not applicable. Cloud exposure remains partial because it
lacks a safe target-scoped interface. gRPC remains partial and requires
explicit configuration plus a usable gRPC fixture/tooling. See
[module inventory](docs/SecProbe_MODULE_INVENTORY.md).

Other verification limitations, including whether local fixtures were used
for a particular release validation, must be recorded with the corresponding
test evidence; the presence of a module or UI view is not proof that a live
execution occurred.
