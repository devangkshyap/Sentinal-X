from __future__ import annotations

import argparse
import sys
import traceback

from cli import __version__
from cli.commands import CliError, _redact_output, run_command


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secprobe",
        description="SecProbe web vulnerability assessment CLI.",
        epilog="Only scan targets you own or are explicitly authorized to assess.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show detailed error information for debugging.",
    )
    commands = parser.add_subparsers(dest="command")

    commands.add_parser("version", help="Show the SecProbe version.")

    scan = commands.add_parser("scan", help="Run a DAST scan using the existing scanner.")
    scan.add_argument("target", help="Authorized HTTP or HTTPS target URL.")
    scan.add_argument("--depth", type=int, default=3, help="Maximum crawl depth (0-10).")
    scan.add_argument(
        "--profile",
        choices=("quick", "standard", "deep", "api", "full"),
        help="Select the quick, standard, deep, API, or full scan profile.",
    )
    scan.add_argument(
        "--sequence-file",
        help="JSON or YAML API sequence workflow definition to execute during the scan.",
    )
    scan.add_argument(
        "--auth-file",
        help="Path to a local JSON authentication configuration (never included in output).",
    )
    scan.add_argument(
        "--safety-mode",
        choices=("safe", "intrusive", "lab"),
        default="safe",
        help="Select the existing backend safety policy; safe is the default.",
    )
    scan.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Per-request timeout in seconds (1-60; backend maximum is 60).",
    )
    scan.add_argument(
        "--nuclei",
        dest="nuclei",
        action="store_true",
        default=None,
        help="Enable the optional Nuclei engine with safe templates.",
    )
    scan.add_argument(
        "--no-nuclei",
        dest="nuclei",
        action="store_false",
        default=None,
        help="Disable Nuclei even when NUCLEI_ENABLED is set.",
    )
    scan.add_argument(
        "--json-output",
        help="Write a machine-readable scan result summary to this file.",
    )

    api = commands.add_parser("api", help="Run an API definition scan using existing importers.")
    api_commands = api.add_subparsers(dest="api_command", required=True)
    api_scan = api_commands.add_parser("scan", help="Scan an authorized API target.")
    api_scan.add_argument("target", help="Authorized HTTP or HTTPS API target URL.")
    api_scan.add_argument("--openapi", action="append", default=[], help="OpenAPI/Swagger file path.")
    api_scan.add_argument("--postman", action="append", default=[], help="Postman collection file path.")
    api_scan.add_argument("--har", action="append", default=[], help="HAR file path.")
    api_scan.add_argument("--graphql", action="append", default=[], help="GraphQL schema file path.")
    api_scan.add_argument("--websocket", dest="websocket_urls", action="append", default=[], help="Authorized ws:// or wss:// endpoint.")
    api_scan.add_argument("--depth", type=int, default=3, help="Maximum crawl depth (0-10).")
    api_scan.add_argument("--profile", choices=("quick", "standard", "deep", "api", "full"))
    api_scan.add_argument("--sequence-file", help="JSON or YAML API sequence workflow definition.")
    api_scan.add_argument("--auth-file", help="Local JSON authentication configuration.")
    api_scan.add_argument("--safety-mode", choices=("safe", "intrusive", "lab"), default="safe")
    api_scan.add_argument("--timeout", type=int, default=10, help="Per-request timeout (1-60 seconds).")
    api_scan.add_argument("--nuclei", dest="nuclei", action="store_true", default=None)
    api_scan.add_argument("--no-nuclei", dest="nuclei", action="store_false", default=None)
    api_scan.add_argument("--json-output", help="Write the scan result summary to this file.")

    sast = commands.add_parser("sast", help="Scan an authorized GitHub or allow-listed local repository.")
    sast_sources = sast.add_mutually_exclusive_group(required=True)
    sast_sources.add_argument("--repo", help="Credential-free HTTPS GitHub repository URL.")
    sast_sources.add_argument("--local", help="Local repository path inside SECPROBE_SAST_LOCAL_ROOTS.")
    sast.add_argument("--branch", help="GitHub branch to scan (defaults to the repository default branch).")

    commands.add_parser("attack-paths", help="Show evidence-based attack paths for a scan.")
    commands.choices["attack-paths"].add_argument("scan_id", help="Existing scan ID.")

    commands.add_parser("scans", help="List scans stored by the backend.")

    risk = commands.add_parser("risk", help="Show the risk assessment for a completed scan.")
    risk.add_argument("scan_id", help="Existing completed scan ID.")

    ai = commands.add_parser("ai", help="Request advisory AI analysis for a completed scan.")
    ai.add_argument("scan_id", help="Existing completed scan ID.")
    ai.add_argument(
        "--finding",
        help="Analyze one finding by its deterministic fingerprint.",
    )

    findings = commands.add_parser("findings", help="List findings for a scan.")
    findings.add_argument("scan_id", help="Existing scan ID.")
    findings.add_argument(
        "--severity",
        choices=("critical", "high", "medium", "low", "info"),
        help="Filter findings by severity.",
    )

    report = commands.add_parser("report", help="Show reports for a scan.")
    report.add_argument("scan_id", help="Existing scan ID.")
    report.add_argument(
        "--format",
        choices=("json", "pdf", "sarif", "junit"),
        help="Select one report format; SARIF and JUnit are generated from stored findings.",
    )
    report.add_argument("--output", help="Copy the selected report to this path.")

    gate = commands.add_parser("gate", help="Evaluate a completed scan against CI security thresholds.")
    gate.add_argument("scan_id", help="Existing completed scan ID.")
    gate.add_argument(
        "--fail-on",
        action="append",
        choices=("critical", "high", "medium", "low", "info"),
        help="Fail on this severity or higher; may be repeated.",
    )
    gate.add_argument(
        "--min-security-score",
        type=int,
        help="Fail when the Risk Engine Security Score is below this value (0-100).",
    )
    gate.add_argument("--json", action="store_true", help="Print the gate result as JSON.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "version":
        print(f"SecProbe v{__version__}")
        print("Web Vulnerability Assessment Platform")
        return 0

    try:
        return run_command(args)
    except CliError as exc:
        print(f"Error: {_redact_output(str(exc))}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        if args.verbose:
            sys.stderr.write(_redact_output(traceback.format_exc()))
        else:
            print(f"Error: {_redact_output(str(exc))}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
