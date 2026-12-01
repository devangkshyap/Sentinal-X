# CI/CD Security Gate

`secprobe gate <scan_id>` evaluates a completed scan against the stored Risk
Engine assessment and canonical findings. Threshold options are repeatable:

```text
secprobe gate <scan_id> --fail-on critical
secprobe gate <scan_id> --fail-on high --min-security-score 80
```

`--fail-on high` fails on High and Critical findings. Multiple severity
thresholds use the most inclusive (lowest) selected severity. Without a
threshold, the gate passes any completed scan unless a minimum score is set.

Environment alternatives:

```text
SECPROBE_GATE_FAIL_ON=high,critical
SECPROBE_GATE_MIN_SECURITY_SCORE=80
```

Stable exit codes:

| Code | Meaning |
|---:|---|
| `0` | Scan completed and gate passed |
| `1` | Scan completed but security thresholds failed |
| `2` | Invalid configuration, usage, or scan identifier |
| `3` | Scan failed/incomplete or scanner/storage infrastructure failed |

Use the machine-readable `--json-output` scan summary to carry the generated
scan ID between commands. The scan command itself uses the existing local
backend engine.

## Generic shell

```sh
secprobe scan "$SECPROBE_TARGET" --profile "${SECPROBE_PROFILE:-standard}" \
  --json-output secprobe-scan.json
SCAN_ID="$(python -c 'import json; print(json.load(open("secprobe-scan.json", encoding="utf-8"))["scan_id"])')"
secprobe gate "$SCAN_ID" --fail-on "${SECPROBE_GATE_FAIL_ON:-high}" \
  --min-security-score "${SECPROBE_GATE_MIN_SECURITY_SCORE:-80}"
secprobe report "$SCAN_ID" --format sarif --output secprobe.sarif
secprobe report "$SCAN_ID" --format junit --output secprobe.junit.xml
```

The target, database path, and thresholds should be configured by the CI
environment. Do not store credentials in example files. Scan only authorized
targets.

## GitHub Actions

See [`.github/workflows/secprobe.yml`](ci/github-actions.yml). Configure
`SECPROBE_TARGET` as a repository/environment variable and configure any
required credentials using the platform's secret store.

## GitLab CI

See [`gitlab-ci.yml`](ci/gitlab-ci.yml). The scan result JSON is passed as a
job artifact to the gate stage.

## Jenkins

See [`Jenkinsfile`](ci/Jenkinsfile). Provide target and thresholds through
Jenkins-managed environment configuration.

These examples require the Python package and project runtime dependencies;
they do not require Redis, Celery, or a separate scanner service for the local
CLI path.
