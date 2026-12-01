"""
A05: Security Misconfiguration — HTTP Security Headers Scanner

Checks for missing or misconfigured security response headers.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

# Version pattern: matches things like Apache/2.4.51, nginx/1.21.6, PHP/8.1.2
_VERSION_RE = re.compile(r'\d+\.\d+(?:\.\d+)?')


# (header, rule id, description, confidence, severity)
REQUIRED_HEADERS = [
    ('X-Content-Type-Options', 'SECURITY-HEADER-XCTO-MISSING',
     'Response omits X-Content-Type-Options; browsers may MIME-sniff some responses.', 80, 'low'),
    ('X-Frame-Options', 'SECURITY-HEADER-FRAME-PROTECTION-MISSING',
     'No frame protection header or CSP frame-ancestors directive was observed.', 80, 'low'),
    ('Content-Security-Policy', 'SECURITY-HEADER-CSP-MISSING',
     'Response omits Content-Security-Policy; impact depends on application content and other controls.', 65, 'low'),
    ('Referrer-Policy', 'SECURITY-HEADER-REFERRER-POLICY-MISSING',
     'Response omits Referrer-Policy; referrer behavior is left to browser defaults.', 60, 'informational'),
    ('Permissions-Policy', 'SECURITY-HEADER-PERMISSIONS-POLICY-MISSING',
     'Response omits Permissions-Policy; browser features are not restricted by this header.', 60, 'informational'),
]

HEADER_REMEDIATION = {
    "X-Content-Type-Options": "Set X-Content-Type-Options: nosniff on responses, especially those containing user-controlled content.",
    "X-Frame-Options": "Set X-Frame-Options to DENY or SAMEORIGIN, or enforce an appropriate CSP frame-ancestors directive.",
    "Content-Security-Policy": "Define and enforce a restrictive Content-Security-Policy tailored to the application's required scripts, styles, and resources.",
    "Referrer-Policy": "Set Referrer-Policy to strict-origin-when-cross-origin or a stricter policy suited to the application.",
    "Permissions-Policy": "Set a Permissions-Policy allowlist that disables unused browser features and permits only required origins.",
}

DANGEROUS_HEADER_VALUES = [
    ('Server',            r'.+',          'Server header identifies server software.', 60),
    ('X-Powered-By',      r'.+',          'X-Powered-By discloses technology stack.', 65),
    ('X-AspNet-Version',  r'.+',          'X-AspNet-Version discloses .NET version.', 70),
    ('X-Generator',       r'.+',          'X-Generator discloses CMS/framework version.', 65),
]


class HeaderScanner:
    """Scanner for A05: Security Misconfiguration via HTTP headers."""

    def __init__(self, timeout: int = 10, session: Optional[requests.Session] = None) -> None:
        self.timeout = timeout
        self.session = session or requests.Session()
        if not session:
            self.session.headers.update({"User-Agent": "vuln-scanner/1.0"})

    def scan_url(self, url: str, params: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        """Check response headers for security misconfigurations."""
        findings = []
        print(f"Checking security headers on: {url}")

        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
        except requests.RequestException as exc:
            print(f"Header scan failed for {url}: {exc}")
            return findings

        headers = resp.headers

        # Missing required headers
        lower_headers = {k.lower(): str(v) for k, v in headers.items()}
        content_type = lower_headers.get("content-type", "").split(";", 1)[0].strip().lower()
        browser_document = not content_type or content_type in {"text/html", "application/xhtml+xml"}
        csp = lower_headers.get('content-security-policy', '')
        frame_ancestors_configured = bool(
            re.search(r"(?:^|;)\s*frame-ancestors(?:\s|;|$)", csp, re.IGNORECASE)
        )
        for header, rule_id, description, confidence, severity in REQUIRED_HEADERS:
            if header in {"Content-Security-Policy", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"} and not browser_document:
                continue
            if header == 'X-Frame-Options' and frame_ancestors_configured:
                continue
            if header.lower() not in {k.lower() for k in headers.keys()}:
                findings.append({
                    'vulnerable': False,
                    'type': 'header-missing',
                    'param': header,
                    'payload': 'N/A',
                    'title': f'Missing {header}',
                    'description': description,
                    'remediation': HEADER_REMEDIATION[header],
                    'evidence': f'HTTP {resp.status_code} response omitted {header}.',
                    'security_impact': description,
                    'finding_status': 'observation',
                    'rule_id': rule_id,
                    'severity': severity,
                    'confidence': confidence,
                    'url': url,
                    'metadata': {
                        'rule_id': rule_id,
                        'finding_status': 'observation',
                        'security_impact': description,
                    },
                })

        if (
            urlparse(url).scheme.lower() == "https"
            and "strict-transport-security" not in lower_headers
        ):
            findings.append({
                'vulnerable': False,
                'type': 'header-hsts-missing',
                'param': 'Strict-Transport-Security',
                'payload': 'N/A',
                'title': 'Missing Strict-Transport-Security',
                'description': 'HTTPS response omits HSTS; browsers may permit a future downgrade to HTTP.',
                'remediation': 'Set Strict-Transport-Security after confirming HTTPS is supported for the host and its included subdomains.',
                'evidence': f'HTTPS {resp.status_code} response omitted Strict-Transport-Security.',
                'security_impact': 'HSTS helps prevent protocol downgrade and cookie-stripping attacks.',
                'finding_status': 'observation',
                'rule_id': 'SECURITY-HEADER-HSTS-MISSING',
                'severity': 'low',
                'confidence': 85,
                'url': url,
                'metadata': {
                    'rule_id': 'SECURITY-HEADER-HSTS-MISSING',
                    'finding_status': 'observation',
                    'applicability': 'https',
                },
            })

        # Information-disclosing headers — version-specific vs generic
        # Cloud providers / CDN names that carry no exploitable info
        _GENERIC_SERVERS = {
            'vercel', 'cloudflare', 'netlify', 'heroku', 'aws',
            'amazons3', 'gws', 'gse', 'cloudfront', 'akamai',
            'fastly', 'fly', 'railway', 'render', 'digitalocean',
        }

        for header, pattern, evidence, confidence in DANGEROUS_HEADER_VALUES:
            value = headers.get(header, '')
            if value:
                has_version = bool(_VERSION_RE.search(value))
                server_tokens = value.strip().lower().split()
                is_generic_server = (
                    header.lower() == 'server'
                    and not has_version
                    and bool(server_tokens)
                    and server_tokens[0].split('/')[0] in _GENERIC_SERVERS
                )

                if is_generic_server:
                    findings.append({
                        'vulnerable': False,
                        'type': 'header-info-disclosure-generic',
                        'param': header,
                        'payload': 'N/A',
                        'title': 'Generic server header disclosure',
                        'description': 'The Server header identifies a cloud or CDN provider; no software version was observed.',
                        'evidence': f'HTTP {resp.status_code} response included Server: {value[:80]}; no version pattern detected.',
                        'confidence': 30,
                        'severity': 'informational',
                        'finding_status': 'observation',
                        'rule_id': 'SECURITY-HEADER-GENERIC-DISCLOSURE',
                        'url': url,
                        'metadata': {
                            'rule_id': 'SECURITY-HEADER-GENERIC-DISCLOSURE',
                            'finding_status': 'observation',
                        },
                    })
                elif has_version:
                    description = (
                        f'{header} exposes a software identifier and version; verify whether '
                        'the identified version is affected by a relevant vulnerability.'
                    )
                    findings.append({
                        'vulnerable': False,
                        'type': 'header-info-disclosure-versioned',
                        'param': header,
                        'payload': 'N/A',
                        'title': f'Versioned {header} disclosure',
                        'description': description,
                        'evidence': f'HTTP {resp.status_code} response included {header}: {value[:80]}',
                        'confidence': confidence,
                        'severity': 'informational',
                        'finding_status': 'observation',
                        'rule_id': 'SECURITY-HEADER-VERSION-DISCLOSURE',
                        'url': url,
                        'metadata': {
                            'rule_id': 'SECURITY-HEADER-VERSION-DISCLOSURE',
                            'finding_status': 'observation',
                        },
                    })
                else:
                    description = (
                        f'{header} identifies a technology but does not include a version; '
                        'version-specific exposure was not established.'
                    )
                    findings.append({
                        'vulnerable': False,
                        'type': 'header-info-disclosure-generic',
                        'param': header,
                        'payload': 'N/A',
                        'title': f'Generic {header} disclosure',
                        'description': description,
                        'evidence': f'HTTP {resp.status_code} response included {header}: {value[:80]}; no version pattern detected.',
                        'confidence': 40,
                        'severity': 'informational',
                        'finding_status': 'observation',
                        'rule_id': 'SECURITY-HEADER-GENERIC-DISCLOSURE',
                        'url': url,
                        'metadata': {
                            'rule_id': 'SECURITY-HEADER-GENERIC-DISCLOSURE',
                            'finding_status': 'observation',
                        },
                    })

        # CSP quality check
        csp = headers.get('Content-Security-Policy', '')
        if csp:
            findings.extend(self._check_csp_quality(url, csp))

        # CORS misconfiguration
        findings.extend(self._check_cors(url, resp))

        return findings

    def scan_form(self, form_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        return []  # Header checks are URL-level

    def _check_csp_quality(self, url: str, csp: str) -> List[Dict[str, Any]]:
        findings = []
        directives = {}
        for directive in csp.split(";"):
            parts = directive.strip().lower().split()
            if parts:
                directives[parts[0]] = parts[1:]
        script_sources = directives.get("script-src", directives.get("default-src", []))
        inline_script_sources = directives.get(
            "script-src-elem",
            directives.get("script-src", directives.get("default-src", [])),
        )
        has_nonce_or_hash = any(
            value.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
            for value in inline_script_sources
        )

        if "'unsafe-inline'" in inline_script_sources and not has_nonce_or_hash:
            findings.append({
                'vulnerable': False,
                'type': 'header-weak-csp',
                'param': 'Content-Security-Policy',
                'payload': 'N/A',
                'title': 'Potentially permissive CSP inline-script directive',
                'evidence': "CSP contains 'unsafe-inline'; impact depends on effective script-src directives, nonces/hashes, and application usage.",
                'severity': 'low',
                'finding_status': 'potential',
                'rule_id': 'SECURITY-CSP-UNSAFE-INLINE',
                'confidence': 85,
                'url': url,
                'metadata': {
                    'rule_id': 'SECURITY-CSP-UNSAFE-INLINE',
                    'finding_status': 'potential',
                },
            })

        if "'unsafe-eval'" in script_sources:
            findings.append({
                'vulnerable': False,
                'type': 'header-weak-csp',
                'param': 'Content-Security-Policy',
                'payload': 'N/A',
                'title': 'Potentially permissive CSP eval directive',
                'evidence': "CSP contains 'unsafe-eval'; exploitability depends on application use of eval-like execution sinks.",
                'severity': 'low',
                'finding_status': 'potential',
                'rule_id': 'SECURITY-CSP-UNSAFE-EVAL',
                'confidence': 80,
                'url': url,
                'metadata': {
                    'rule_id': 'SECURITY-CSP-UNSAFE-EVAL',
                    'finding_status': 'potential',
                },
            })

        return findings

    def _check_cors(self, url: str, resp: requests.Response) -> List[Dict[str, Any]]:
        findings = []
        acao = resp.headers.get('Access-Control-Allow-Origin', '')

        if acao == '*':
            findings.append({
                'vulnerable': False,
                'type': 'header-cors-wildcard-public',
                'param': 'Access-Control-Allow-Origin',
                'payload': 'N/A',
                'title': 'Wildcard CORS origin observed',
                'evidence': (
                    'Access-Control-Allow-Origin is "*". This configuration permits '
                    'non-credentialed cross-origin reads; sensitive data exposure was not established.'
                ),
                'remediation': (
                    'If this endpoint intentionally serves public, non-sensitive content, wildcard CORS '
                    '(Access-Control-Allow-Origin: *) is expected and safe. If this endpoint exposes sensitive '
                    'resources or user-specific data, configure an explicit allowlist of trusted origins.'
                ),
                'severity': 'informational',
                'finding_status': 'observation',
                'rule_id': 'SECURITY-CORS-WILDCARD-OBSERVED',
                'cwe': 'CWE-942',
                'owasp_category': 'A05:2021 Security Misconfiguration',
                'confidence': 100,
                'url': url,
                'metadata': {
                    'rule_id': 'SECURITY-CORS-WILDCARD-OBSERVED',
                    'finding_status': 'observation',
                    'cwe': 'CWE-942',
                },
            })

        # Check if CORS reflects arbitrary Origin
        try:
            probe_resp = self.session.get(
                url,
                headers={'Origin': 'https://evil.example.com'},
                timeout=self.timeout,
            )
            reflected_acao = probe_resp.headers.get('Access-Control-Allow-Origin', '')
            acac = probe_resp.headers.get('Access-Control-Allow-Credentials', '')

            if reflected_acao == 'https://evil.example.com' and acac.lower() == 'true':
                findings.append({
                    'vulnerable': False,
                    'type': 'header-cors-reflect-origin',
                    'param': 'Access-Control-Allow-Origin',
                    'payload': 'Origin: https://evil.example.com',
                    'evidence': (
                        'The endpoint reflected a supplied Origin and allowed credentials. '
                        'Sensitive cross-origin data exposure was not established.'
                    ),
                    'remediation': (
                        'Do not dynamically reflect untrusted Origin headers when Access-Control-Allow-Credentials '
                        'is true. Validate the Origin request header against a strict server-side allowlist of '
                        'authorized origins.'
                    ),
                    'title': 'Potential credentialed CORS origin reflection',
                    'severity': 'low',
                    'finding_status': 'potential',
                    'rule_id': 'SECURITY-CORS-CREDENTIALED-ORIGIN-REFLECTION',
                    'cwe': 'CWE-942',
                    'owasp_category': 'A05:2021 Security Misconfiguration',
                    'confidence': 70,
                    'url': url,
                    'metadata': {
                        'rule_id': 'SECURITY-CORS-CREDENTIALED-ORIGIN-REFLECTION',
                        'finding_status': 'potential',
                        'cwe': 'CWE-942',
                    },
                })
        except requests.RequestException:
            pass

        return findings