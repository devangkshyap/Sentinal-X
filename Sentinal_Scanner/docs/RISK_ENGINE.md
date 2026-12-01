# Risk Engine

SecProbe A uses `scanner.security.risk_engine.SecurityRiskEngine` as the single
deterministic source for finding risk and scan Security Score.

For each normalized finding, the engine combines a validated CVSS base score
and occurrence count into `risk_score`, `risk_level`, and `priority`.
Confidence remains a separate detection-quality field and does not change
CVSS or internal risk. The scan assessment reports Security Score, Overall
Risk, severity and priority
distributions, top risks, and a formula breakdown.

The frontend displays backend values; it does not recalculate them. The
CI/CD gate also consumes the stored Risk Engine assessment and canonical
findings. Security gate failure is not a scanner execution failure.

Scanner facts such as severity, CVSS, finding fingerprint, source engine, and
occurrence count remain scanner-owned. The optional AI Security Analyst is
advisory and cannot modify these fields.

## Formula and limitations

- CVSS values use **CVSS v3.1 base scores**. A score/vector pair is checked
  for consistency; rules without sufficient classification and scoring inputs
  remain unassessed rather than receiving a generic vector. Historical
  score-only values remain readable for compatibility but do not acquire an
  invented vector. Unassessed scores remain `null` in canonical findings and
  storage; a valid CVSS score of `0.0` remains distinct from missing data.
  Missing security headers and wildcard CORS observations are not assigned
  CVSS without evidence of a vulnerability-specific impact. Each finding
  carries a `cvss_assessment_status` (`assessed`, `score_only`, or
  `not_assessed`) and a reason; the PDF and JSON preserve that distinction.
- Per-finding internal risk is
  `round_half_up(min(100, CVSS * 10 * (1 + min(occurrences - 1, 4) * 0.05)))`.
  Confidence is displayed separately and is not a multiplier.
- Security Score is `100 - round_half_up(occurrence-weighted mean of assessed
  finding risk scores)`, bounded to 0–100. Findings without assessed CVSS are
  excluded from the numeric mean and counted as not assessed. A mixed set is
  marked partial; no assessed findings produce no numeric score.
- `round_half_up(x)` means `floor(x + 0.5)`. The occurrence multiplier is
  capped at 1.20. An informational observation without CVSS remains
  unassessed; only a valid, assessed CVSS 0.0 can contribute zero risk.

This is an internal prioritization heuristic, not CVSS, exploitation
probability, or a compliance score. The score depends on the available
evidence and supplied CVSS inputs. Unassessed findings and incomplete
coverage must remain visible alongside numeric results.
