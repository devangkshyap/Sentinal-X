# Sentinal X Report Generation Mapping

This document records the source-to-source report-generation comparison completed
before the PDF changes. The Sentinalalal project was inspected read-only;Sentinalinalinal
files are used at runtime or modified by Sentinal X.

## Pipeline comparison

| Report concern | Sentinalalal reference | Sentinal X implementation | Action |
|---|---|---|---|
| DAST report entry point | `api_server.py` calls `scanner.reporting.pdf_generator.generate_pdf_report` after scan normalization | `backend/api_server.py` calls the same logical boundary after canonical finding and telemetry aggregation | Keep the Sentinal orchestration and data sources |
| Primary renderer | `scanner/reporting/pdf_generator.py` uses ReportLab flowables, Letter pages, footer callback | `backend/scanner/reporting/pdf_generator.py` uses the same ReportLab architecture and Letter pages | Extend the active renderer rather than introduce a second engine |
| SAST renderer | `scanner/reporting/pdf_generator_sast_patch.py` renders finding cards and code evidence | `backend/scanner/reporting/pdf_generator_sast_patch.py` provides the equivalent Sentinal SAST detail renderer | Preserve the separate SAST path and Sentinal evidence |
| Finding normalization | `_normalize_report_finding`, followed by canonical conversion and deduplication | `_normalize_report_finding`, `report_finding_sources`, risk assessment, and module telemetry are already active | Do not copy Sentinalalal assessment logic |
| Summary and coverage | Summary statistics, risk distribution, OWASP coverage, findings table, CVE summary, compliance, scenarios, methodology | Existing renderer already emits these sections plus URL telemetry, API coverage, module status, CVSS assessment, and scan timing | Make the section hierarchy explicit and improve presentation |
| Finding details | Severity badge, metadata table, evidence, reproduction, remediation, references | Existing renderer has these fields plus validated CVSS/risk and evidence provenance | Keep Sentinal validation and unsupported-score handling |
| Branding | Sentinalalal logo/product metadata Sentinalinalinal-specific asset search | Existing Sentinal logo assets are in `frontend/public`; metadata derives from `product_identity.py` | Use a dedicated Sentinal X report identity and Sentinal assets only |
| Download workflow | Report is written after a completed scan and served as an attachment | `api_server.py` stores `report_path`, refreshes artifacts after enrichment, and serves `/api/download/<scan_id>` | Preserve scan association and make reportable status explicit |

## Required Sentinal X report structure

The active renderer will present the following order:

1. Branded cover and scan metadata.
2. Executive summary and security posture.
3. Scan overview, URL/form/API telemetry, and module coverage.
4. Severity dashboard and findings summary.
5. Detailed vulnerability findings.
6. OWASP/compliance and technical details.
7. Recommendations, methodology, limitations, and appendix material.

Values that are absent from Sentinal telemetry remain explicitly marked as
`Not tested`, `Not available`, or `Not assessed`. Findings are rendered from
the stored Sentinal scan data; benchmark fixtures and Sentinalalal results are never
embedded in production reports.

## Safety and compatibility constraints

- The active Flask/Socket.IO backend remains the only report orchestration path.
- Sentinalalal is a read-only comparison source and is never imported or launched.
- Sentinal SQLi, XSS, SSRF, CVSS, deduplication, risk, and module-status logic
  remain authoritative.
- Generated PDF metadata, visible branding, and filenames use Sentinal X.
- Existing report APIs remain available, with report generation failures surfaced
  through the existing API/logging paths.
