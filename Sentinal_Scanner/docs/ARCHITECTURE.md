# SecProbe A Architecture

## Runtime path

```text
CLI / React UI / HTTP API
  -> API validation, authorization and target policy
  -> scan orchestration
  -> crawler / Playwright discovery / API importers / sequence runner
  -> existing scanner modules and optional Nuclei adapter
  -> normalized canonical Finding objects
  -> fingerprint and deduplication
  -> deterministic Risk Engine
  -> scan state and finding storage
  -> JSON/PDF/SARIF/JUnit, API responses, and UI
```

The CLI imports and calls the existing backend orchestration; it does not
contain a second vulnerability scanner. The React app reads backend APIs and
Socket.IO progress events.

## Trust boundaries

- Authorization confirmation in the UI is an operator acknowledgement, not a
  substitute for legal authorization.
- The backend validates targets and imported sources. Frontend validation is
  for usability only and is never the security boundary.
- Nuclei runs through the existing adapter, template trust controls, and policy.
- Report output uses canonical stored findings. Secret redaction is applied at
  serialization boundaries.
- Gemini is an optional advisory consumer of sanitized results. It cannot
  update scanner-owned fields.

## Data model

`scanner.core.models.Finding` is the canonical vulnerability model. Raw module
results are normalized and deduplicated before Risk Engine assessment and
storage. Report exporters serialize this shared data rather than maintaining
their own detection or scoring models.

## Service configuration

The Flask backend uses the existing storage and scan-state abstractions. The
React UI defaults to `http://127.0.0.1:5001`; deployments can configure the
backend URL. Do not place server credentials in frontend build-time variables.

## Current limitations

- Cloud exposure is partial because the current implementation does not have a
  safe, target-scoped input contract.
- gRPC is explicitly gated and requires the configured tool and an authorized
  gRPC fixture.
- Third-party AI or scanner execution is not evidence of a feature being
  exercised; record actual execution results separately.
