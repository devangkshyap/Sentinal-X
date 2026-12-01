# SecProbe A CLI

SecProbe provides a Linux-friendly command-line interface to the existing scanner in
`backend/scanner/`. The CLI uses the backend's scan lifecycle, target-policy checks,
SQLite storage, findings repository, and generated reports; it does not implement
a second scanner.

## Linux installation

Use Python 3.9-3.14. Python 3.15 is currently not supported by the scanner's
transitive dependency stack (notably semgrep/ruamel.yaml-clib). The editable
install includes the CLI and the scanner dependencies declared by the backend
project.

```bash
git clone <repository>
cd "SecProbe A"
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

The editable install creates the `secprobe` command. The module form is also
available as `python -m cli`.

## Usage

```bash
secprobe --help
secprobe version

# Only scan systems you own or are explicitly authorized to assess.
secprobe scan https://example.com
secprobe scan https://example.com --depth 3 --timeout 30
secprobe scan https://example.com --profile deep --json-output scan.json
# Execute an API sequence workflow while scanning:
secprobe scan https://example.com --sequence-file .\workflow.json
# Run the optional Nuclei engine with its safe template policy.
secprobe scan https://example.com --nuclei

## API security scans

API scans reuse SecProbe's existing importers and DAST modules. Only scan an API
and its imported definitions when you are authorized to assess them. Imported
request URLs outside the exact target origin (or blocked by target policy) are
rejected.

```powershell
secprobe api scan https://api.example.com
secprobe api scan https://api.example.com --openapi .\openapi.yaml
secprobe api scan https://api.example.com --postman .\collection.json
secprobe api scan https://api.example.com --har .\traffic.har
secprobe api scan https://api.example.com --graphql .\schema.graphql
secprobe api scan https://api.example.com --websocket wss://api.example.com/socket
```

Supported definitions are OpenAPI/Swagger, Postman, HAR, and GraphQL. WebSocket
scanning accepts an authorized `ws://` or `wss://` endpoint and uses the existing
WebSocket scanner. API uploads use the configured local worker by default; with
`SECPROBE_ENABLE_CELERY=true` (legacy alias: `SECPROBE_ENABLE_CELERY`), the
existing DAST task queues the uploaded definition
content for worker-side staging and runs the same scan pipeline. Celery deployments
must configure a reachable broker and workers for `scanner.core.worker`.

secprobe scans
secprobe findings <scan_id>
secprobe findings <scan_id> --severity high
secprobe report <scan_id>
secprobe report <scan_id> --format pdf --output ./assessment.pdf
secprobe report <scan_id> --format json --output ./assessment.json
secprobe report <scan_id> --format sarif --output ./assessment.sarif
secprobe report <scan_id> --format junit --output ./assessment.junit.xml
secprobe risk <scan_id>
secprobe attack-paths <scan_id>
secprobe gate <scan_id> --fail-on high --min-security-score 80

# Detailed diagnostics:
secprobe --verbose scan https://example.com
secprobe attack-paths <scan_id>
```

Attack paths are deterministic, evidence-gated summaries of normalized findings.
They are included in completed scan JSON/PDF reports and are available through
`GET /api/scan/<scan_id>/attack-paths`. An empty response means no relationship
was supported by the stored scan evidence; the feature does not use AI to infer
attack chains.

`--depth` is validated by the existing backend (0-10); the scanner may apply its
configured maximum depth. The existing scan request accepts a per-request
`--timeout` of 1-60 seconds. Values above 60 (including 300) are rejected by the
backend schema; the CLI preserves that limit instead of silently changing the
scanner's configuration.

The CLI does not enable private-network scanning. Local/private targets continue
to follow the backend's existing target policy. For an authorized lab, configure
`SECPROBE_ALLOW_PRIVATE_TARGETS` (or its legacy `SECPROBE_ALLOW_PRIVATE_TARGETS`
alias) or lab-mode policy explicitly in the environment; the CLI itself never
sets it.

The `quick`, `standard`, `deep`, `api`, and `full` profiles are supported.
The `quick`, `standard`, and `deep` profiles request crawl depths 1, 3, and 5.
`SECPROBE_MAX_SCAN_DEPTH` remains the configured upper bound (0-5); its legacy
`SECPROBE_MAX_SCAN_DEPTH` alias is still supported. Without an
explicit profile, legacy scans retain the existing default upper bound of 2.
The crawler continues using its existing Playwright SPA discovery and deep-state
exploration, and XSS checks use the existing pooled Playwright DOM verification.

Sequence workflow files use the existing API sequence format accepted by
`sequence_workflows`: a JSON/YAML object with a `steps` array, or a list of
workflow objects. Steps support `method`, `url`, `headers`, `params`, `json` or
`body`, `extract`, and `assertions`; extracted values can be referenced as
`{{variable}}` in later steps. Safe mode skips state-changing methods unless a
step is explicitly marked safe/disposable. Workflow requests remain confined to
the authorized target origin by default.

The existing browser macro format remains available in API authentication
configuration under `auth.workflows`. Its workflow objects support `name`,
`match` or `start_url`, `once`, and `steps` using the existing browser actions
(`goto`, `click`, `fill`, `press`, `check`, `uncheck`, `select`, `wait`,
`wait_for_url`, `set_storage`, and `evaluate`). The CLI `--sequence-file`
option is for the separate HTTP/API sequence format above.

## Optional Nuclei engine

Nuclei is off by default. Install the Nuclei executable and templates separately,
then enable it for one scan with `--nuclei`, or set `NUCLEI_ENABLED=true` to use
it by default. `--no-nuclei` overrides that environment default. The executable
can be selected with `NUCLEI_BINARY`; `SECPROBE_NUCLEI_BIN` and its legacy
`SECPROBE_NUCLEI_BIN` alias, along with managed Nuclei configuration, continue to
be recognized. A requested scan fails early
with an installation hint if the executable is unavailable.

The integrated path uses the existing safe policy and excludes brute-force,
destructive, DoS, fuzzing, headless/code, RCE, and intrusive template tags.
Rate, concurrency, per-request timeout, and whole-process timeout are bounded by
`NUCLEI_RATE_LIMIT`, `NUCLEI_CONCURRENCY`, `NUCLEI_TIMEOUT`, and
`NUCLEI_PROCESS_TIMEOUT`. Results enter the existing finding normalization,
deduplication, storage, evidence, and report pipelines; enabling Nuclei adds a
second engine to SecProbe A without replacing its existing scanner.

## Storage and reports

The CLI uses the existing backend storage and does not create another database.
By default, SQLite state is stored at `backend/reports/secprobe.sqlite3`, and report
artifacts are stored in `backend/reports/`. Set `SECPROBE_DB_PATH` to select a
database; the legacy `SECPROBE_DB_PATH` setting remains supported as a fallback.
PostgreSQL/Redis behavior, if configured for the backend, remains controlled by
the backend's existing environment settings.

## Commands

- `version`: show the CLI version.
- `scan <target>`: validate and run a DAST scan, display actual backend progress
  events, then summarize the stored result and report paths.
- `scans`: list the latest scan states from backend storage.
- `findings <scan_id>`: show stored findings, optionally filtered by severity.
- `risk <scan_id>`: display the stored Risk Engine assessment and Security Score.
- `attack-paths <scan_id>`: display evidence-backed attack paths.
- `report <scan_id>`: list existing JSON/PDF artifacts, copy an existing report,
  or generate SARIF/JUnit from stored canonical findings.
- `gate <scan_id>`: compare a completed scan to severity and Security Score
  thresholds. `--fail-on high` includes Critical findings. Thresholds can also
  be configured with `SECPROBE_GATE_FAIL_ON` and
  `SECPROBE_GATE_MIN_SECURITY_SCORE`.

The CLI returns stable CI exit codes: 0 for success/pass, 1 for a security gate
failure, 2 for usage/configuration errors, and 3 for scanner or infrastructure
failures. `scan --json-output <path>` writes a scan summary, including the
generated scan ID, for subsequent CI commands.

## Troubleshooting

- **Scanner is not available / missing dependency:** activate the virtual
  environment and run `python -m pip install -e .`.
- **Target validation failed:** use an HTTP(S) URL and check the existing
  private-network/SSRF target policy. The CLI does not bypass it.
- **Scan not found:** check that `SECPROBE_DB_PATH` (legacy alias:
  `SECPROBE_DB_PATH`) points to the same database used by the backend.
- **Report not found:** reports are listed only when their files exist in the
  backend's configured reports directory.
- **Verbose diagnostics:** add `--verbose` before the command to show a traceback
  for unexpected errors.
