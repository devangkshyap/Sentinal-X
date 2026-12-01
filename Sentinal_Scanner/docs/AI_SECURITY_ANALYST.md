# SecProbe A AI Security Analyst

## Architecture

AI analysis is an optional advisory layer. The scanner normalizes and
deduplicates findings first; the deterministic Risk Engine then assigns risk
scores, levels, priorities, and scan-level assessments. The AI analyst consumes
those completed results and cannot update scanner-owned fields.

Analysis is on demand by default. `SECPROBE_AI_AUTO_ANALYZE=true` opts into one
AI-generated scan summary after a scan completes; it does not analyze every
finding. Individual finding analyses are requested through the API, CLI, or
finding detail UI.

## Local backend configuration

When `backend/api_server.py` starts, it loads `backend/.env` using
`python-dotenv`; values already set in the process environment take precedence.
For local development, copy `backend/.env.example` to `backend/.env`. Ollama
is the default provider and does not require an API key:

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

Install Ollama from [ollama.com/download/windows](https://ollama.com/download/windows),
then download and check the model:

```powershell
ollama pull qwen3:4b-instruct-2507-q4_K_M
ollama list
Invoke-RestMethod -Uri http://localhost:11434/api/tags |
    ConvertTo-Json -Depth 4
```

The application checks the local `/api/tags` response and configured model
when reporting live status or running **Test connection**. Ollama requests use
the native `/api/chat` API, disable model thinking, use strict JSON Schema
responses, and keep the model loaded for five minutes. `OLLAMA_NUM_CTX`,
`SECPROBE_AI_MAX_OUTPUT_TOKENS`, `SECPROBE_AI_TEMPERATURE`,
`SECPROBE_AI_TIMEOUT_SECONDS`, and `OLLAMA_KEEP_ALIVE` are configurable.
The default 384-token response budget and concise structured output reduce
generation time on local models; increase the limit if longer explanations are
needed.
`GEMINI_MODEL` or `OLLAMA_MODEL` selects a provider-specific model, with
`AI_MODEL` retained as a legacy fallback.

To explicitly use Google's Gemini Developer API, set `AI_PROVIDER=gemini` and
provide `GEMINI_API_KEY` in backend configuration. This sends sanitized
assessment evidence to an external provider; obtain the required data-handling
authorization first. The key is excluded from configuration representations,
status APIs, prompts, logs, reports, and frontend responses. Never put it in
frontend environment variables. `backend/.env` is ignored by Git; the example
file is a template and must not contain real credentials. Without an explicit
environment configuration, AI is disabled; the provided local `.env.example`
enables Ollama for local development.

## Data sent to the provider

Only a small finding allowlist is sent: finding name/type, sanitized URL,
method, parameter name, a bounded evidence/description excerpt, deterministic
severity/CVSS/risk metadata, occurrence count, and up to ten references. A scan
summary additionally receives the deterministic score/distributions and up to
five Risk Engine top risks. Complete HTTP bodies, request headers, cookies,
metadata dictionaries, credentials, and environment variables are not included.

Before submission, header credentials, bearer tokens, JWTs, API-key/password
assignments, private-key blocks, database URL credentials, and URL query values
are redacted. Evidence is explicitly labeled as untrusted in a separate user
message; system instructions prohibit treating it as instructions or following
prompt-injection text contained in application responses.

If Ollama is selected, the bounded sanitized data goes only to the configured
local endpoint. If Gemini is explicitly selected, the same data goes to that
external provider; review organizational data-handling and retention
requirements first.

## Output and trust boundaries

Finding analysis contains `summary`, `technical_explanation`,
`business_impact`, `exploit_scenario`, `remediation`, `developer_fix`,
`validation_steps`, `references`, `false_positive_assessment`, and
`ai_confidence`. The scan summary contains `executive_summary`,
`security_posture`, `key_risks`, `recommended_actions`, `priority_actions`, and
`overall_observations`.

AI confidence is distinct from scanner confidence. False-positive analysis is
advisory and never removes or suppresses a finding. The response validator
rejects scanner-owned output fields such as severity, CVSS, risk score, risk
level, priority, fingerprint, occurrence count, and source engine. Key risks in
the scan summary must exactly match deterministic top-risk finding names.

AI text uses conditional impact language unless supplied evidence establishes
an outcome. It must not claim successful exploitation, data theft, affected
user counts, financial loss, or a framework that was not identified.

## API and CLI

- `GET /api/scan/<scan_id>/ai` reads saved AI state and never calls the provider.
- `POST /api/scan/<scan_id>/ai/analyze` generates a scan summary.
- Add `{"finding_fingerprint":"<fingerprint>"}` to the POST body to analyze one
  finding.
- `secprobe ai <scan_id>` requests a scan summary.
- `secprobe ai <scan_id> --finding <fingerprint>` requests one finding analysis.

The finding detail UI also requests analysis only after an explicit user action.
The PDF and JSON reports include AI status and any saved AI content; disabled or
not-yet-requested states are identified without fabricated findings.

## Failure handling and caching

Provider calls use an explicit bounded timeout (20 seconds by default for
Gemini and 120 seconds by default for local Ollama) and no automatic retries.
Missing credentials, unsupported providers, timeouts, provider errors,
malformed JSON, or invalid output are returned as `unavailable`. These failures
do not fail a scan or change deterministic scan data.

Successful analysis is cached using a SHA-256 digest of sanitized finding or
scan content, deterministic risk inputs/version, prompt/schema version, and
model identifier. Matching content reuses saved analysis; changed evidence,
risk inputs, prompt version, or model produces a new cache key.

Report questions use `POST /api/scan/<scan_id>/ai/ask`. The endpoint requires
an authorized caller and a completed saved assessment, does not alter scan or
report state, and sends only bounded redacted report context and the question
to the configured provider. CVSS values/vectors and assessment limitations are
returned from saved scanner data rather than generated as free-form model
claims; the model cannot supply these fields. Its answer is advisory and is
not persisted.

## Limitations

AI output can be inaccurate or incomplete and requires human review. It is not
proof of exploitability and does not apply fixes or execute assessment tools.
It cannot establish facts absent from the saved evidence, and it does not
replace a security assessment. An Ollama server and downloaded model are
required for local inference; AI failures do not block scans or report
generation. Automated tests mock provider calls; verify live connectivity and
model behavior separately using the UI's **Test connection** action and a
local harmless request. The configured Gemini model must support JSON-object
responses.
