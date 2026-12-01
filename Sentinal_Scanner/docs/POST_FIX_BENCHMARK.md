# Sentinal X Post-Fix Benchmark

Date: 2026-11-02

## Scope and safety

All measurements used a temporary HTTP application bound to `127.0.0.1`.
The fixture contained deterministic reflected XSS, stored XSS, boolean SQL
injection, simulated in-band SSRF metadata, insecure HTTP form submission,
insecure cookies, and missing security headers. No public target was scanned
and no external OOB collaborator was contacted. The Sentinalal source at
`C:\projects\Sentinal_X\Sentinalal-scanner-main` was read-only throughout.

The benchmark ran three repetitions per implementation with equivalent
configuration:

- Static crawl mode, depth 1, one-second module request timeout.
- Three parameterized URLs and two forms.
- SQLi, XSS, SSRF, and crypto scanners through the async engine.
- Crypto and header passive checks against the fixture root.
- Stored-XSS revisit after form injection.

The harness timed each scanner invocation externally because Sentinalal's engine
does not expose module telemetry. Sentinal telemetry and module metrics were
also captured directly.

## Step 1: post-fix source verification

The relevant implementation is in
[`async_engine.py`](../backend/scanner/core/async_engine.py) and
[`api_server.py`](../backend/api_server.py):

- Async and legacy synchronous module calls are bounded with
  `asyncio.wait_for`.
- Timeout outcomes record `timed_out` and `timeouts`, rather than generic
  errors.
- Module metrics retain execution count, findings, errors, and status.
- Passive crypto checks cover a bounded set of discovered URLs using
  `SECPROBE_MAX_CRYPTO_TARGETS`.
- Passive future timeouts are classified separately from ordinary exceptions.
- Overall scan completion now derives from module outcomes:
  `completed`, `failed`, or `timed_out`.
- A scan with partial module failure is no longer reported as successful.

Regression coverage is in
[`test_priority_scanner_regressions.py`](../tests/test_priority_scanner_regressions.py).

## Step 2: execution-state checks

The classification helper returned the expected states:

| Condition | Result |
|---|---|
| Executed with findings | `findings_detected` |
| Executed cleanly | `tested_clean` |
| Explicit skip reason and no execution | `skipped` |
| Module error | `failed` |
| Module timeout | `timed_out` |
| Mixed clean/finding modules | Overall `completed` |
| Any module timeout | Overall `timed_out` |
| Any non-timeout module error | Overall `failed` |

The local benchmark showed Sentinal partial URL failures in some repetitions
because individual slow modules timed out or were cancelled. These were
visible in telemetry and did not become a successful overall scan after the
status fix.

## Step 3: coverage and findings

### Discovery and URL outcomes

| Measurement (mean of 3) | Sentinal | Sentinalal |
|---|---:|---:|
| URLs discovered | 5.0 | 5.0 |
| Forms discovered | 2.0 | 2.0 |
| Parameterized URL pairs | 3.0 | 3.0 |
| URLs attempted | 4.0 | Not exposed by Sentinalal |
| URLs successfully tested | 4.0 | Not exposed by Sentinalal |
| Skipped URLs | 0.0 | Not exposed by Sentinalal |
| Failed URLs | 1.67 | Not exposed by Sentinalal |
| Partial-failure URLs | 1.67 | Not exposed by Sentinalal |

Sentinalal's crawler and scanner completed the same fixture discovery surface, but
its reference engine does not publish equivalent URL telemetry. Those values
are intentionally reported as unavailable rather than inferred.

### Module execution

Durations below are cumulative across five invocations per repetition; modules
run concurrently, so cumulative module time is not wall-clock scan time.

| Module | Sentinal executions | Sentinal cumulative seconds | Sentinalal executions Sentinalinal cumulative seconds |
|---|---:|---:|---:|---:|
| SQLiScanner | 5.0 | 20.004 | 5.0 | 16.536 |
| XSSScanner | 5.0 | 14.263 | 5.0 | 10.857 |
| SSRFScanner | 5.0 | 16.201 | 5.0 | 6.608 |
| CryptoScanner | 5.0 | 0.180 | 5.0 | 0.175 |

SQLiScanner was the slowest cumulative module in both implementations.
Sentinal recorded SQLi timeouts in two of three repetitions, and one
repetition also recorded XSS timeouts. The timeout boundary reduced wall-clock
scan duration while preserving the fixture's validated finding set.

### Validated detection results

| Fixture behavior | Sentinal | Sentinalal | Validation |
|---|---|---|---|
| Boolean SQL injection | Found | Found | Confirmed true/false response difference |
| Reflected XSS | Found | Found | Confirmed payload reflection |
| Stored XSS | Found | Found | Confirmed stored marker reaches dangerous sink |
| In-band SSRF | Found | Found | Confirmed target-controlled metadata indicator |
| Insecure HTTP form submission | Found | Found | Confirmed POST action uses HTTP |
| Insecure cookie | Found | Found | Confirmed missing cookie security attributes |
| Missing security headers | Found | Found | Confirmed absent header checks |

Sentinal produced the same five primary DAST finding types in every
repetition, nine validated DAST findings including form/URL occurrences, and
the same passive and stored-XSS classifications as Sentinalal. No false positive
was observed against this deterministic fixture. This is not a general
false-positive rate: the fixture was intentionally small and controlled.

## Step 4: performance

| Wall-clock measurement (mean of 3) | Sentinal | Sentinalal |
|---|---:|---:|
| Crawl | 0.193 s | 0.151 s |
| Scanner execution | 5.174 s | 14.617 s |

Sentinal's scanner phase was approximately 64.6% faster in this fixture. The
improvement is consistent with bounded module execution and cancellation of
slow work. Crawl time was slightly higher for Sentinal, while discovery
coverage was identical.

This benchmark does **not** contain a pre-fix Sentinal run. No preserved
pre-fix benchmark artifact was available, so a numeric before/after Sentinal
claim would be fabricated. The measured post-fix baseline is the Sentinal
value above.

## Step 5: risk and CVSS comparison

Sentinal's validated CVSS behavior is in
[`cvss_calculator.py`](../backend/scanner/utils/cvss_calculator.py). Sentinalal's
reference calculator was also executed locally for comparison.

| Type | Sentinal | Sentinalal |
|---|---|---|
| SQLi, confidence 100 | 9.8 CRITICAL | 9.8 CRITICAL |
| SQLi, confidence 70 | 9.8 CRITICAL | 7.8 HIGH |
| SSRF, confidence 100 | 10.0 CRITICAL | 9.8 CRITICAL |
| Insecure cookie, confidence 100 | 6.5 MEDIUM | 6.5 MEDIUM |
| Missing header | Not assessed | 4.0 MEDIUM |
| Unsupported type | Not assessed | 5.0 MEDIUM |

Sentinal does not reduce a validated base score merely because confidence is
lower, and it does not invent generic CVSS vectors for unsupported or
observation-only findings. Sentinalal's generic fallback assigns a score to
unsupported findings; that behavior was intentionally not copied.

## Remaining issues

1. SQLi remains the slowest module and can time out on local targets with
   multiple parameters. Its timeout is now visible, but payload scheduling
   could be optimized further.
2. Sentinal telemetry records partial URL failures when one module times out
   while other modules complete. This is accurate, but the UI/report should
   clearly distinguish partial coverage from a fully clean result.
3. Sentinalal does not expose equivalent URL telemetry or native module metrics,
   so those benchmark fields cannot be compared directly.
4. The benchmark used a simulated SSRF response from the local fixture. It
   validates detector behavior and false-reflection rejection, not an actual
   cloud metadata service.

