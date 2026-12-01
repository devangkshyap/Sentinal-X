"""
A02: Cryptographic Failures Scanner

Checks: HTTP vs HTTPS, HSTS, insecure cookies, weak TLS, 
sensitive data exposure, mixed content, HTTP form submissions.
"""
from __future__ import annotations

import re
import ssl
import socket
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests


SENSITIVE_DATA_PATTERNS = [
    (r'\b(?:password|passwd|pwd)\s*[:=]\s*\S+', 'Plaintext password in response'),
    (r'\b(?:api[_-]?key|apikey)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{16,}', 'API key exposed'),
    (r'\b(?:secret|token)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{16,}', 'Secret/token exposed'),
    (r'(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})', 'Potential payment-card number pattern observed'),
    (r'\bSSN\s*[:=]?\s*\d{3}-\d{2}-\d{4}\b', 'SSN pattern detected'),
]

WEAK_CIPHERS = ['RC4', 'DES', '3DES', 'MD5', 'NULL', 'EXPORT', 'anon', 'IDEA', 'RC2']


class _MixedContentResourceParser(HTMLParser):
    """Collect HTTP resources by browser-loaded element, excluding navigation links."""

    _ELEMENT_ATTRIBUTES = {
        ("script", "src"): ("active", "script"),
        ("iframe", "src"): ("active", "frame"),
        ("frame", "src"): ("active", "frame"),
        ("embed", "src"): ("active", "embedded-document"),
        ("object", "data"): ("active", "embedded-document"),
        ("img", "src"): ("passive", "image"),
        ("img", "srcset"): ("passive", "image"),
        ("audio", "src"): ("passive", "audio"),
        ("video", "src"): ("passive", "video"),
        ("video", "poster"): ("passive", "image"),
        ("source", "src"): ("passive", "media"),
        ("source", "srcset"): ("passive", "media"),
        ("track", "src"): ("passive", "media-track"),
        ("input", "src"): ("passive", "image"),
        ("form", "action"): ("active", "form-submission"),
    }

    def __init__(self, source_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.source_url = source_url
        self.resources: list[dict[str, str]] = []
        self._resource_counts: dict[str, int] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.lower(): value or "" for name, value in attrs}
        candidates = []
        for (element, attribute), (category, resource_type) in self._ELEMENT_ATTRIBUTES.items():
            if tag.lower() == element and values.get(attribute):
                if element == "input" and values.get("type", "").lower() != "image":
                    continue
                candidates.append((values[attribute], category, resource_type, attribute))

        if tag.lower() == "link":
            rel = set(values.get("rel", "").lower().split())
            if "stylesheet" in rel and values.get("href"):
                candidates.append((values["href"], "active", "stylesheet", "href"))
            elif ({"preload", "modulepreload"} & rel) and values.get("href"):
                as_type = values.get("as", "").lower() or "resource"
                category = "active" if as_type in {"script", "style", "document", "worker"} else "passive"
                candidates.append((values["href"], category, f"preload-{as_type}", "href"))

        for raw_url, category, resource_type, attribute in candidates:
            if attribute == "srcset":
                raw_urls = [item.strip().split()[0] for item in raw_url.split(",") if item.strip()]
            else:
                raw_urls = [raw_url.strip()]
            for value in raw_urls:
                resource_url = urljoin(self.source_url, value)
                if urlparse(resource_url).scheme.lower() == "http":
                    resource_key = "|".join(
                        (tag.lower(), attribute, resource_type, resource_url)
                    )
                    self._resource_counts[resource_key] = (
                        self._resource_counts.get(resource_key, 0) + 1
                    )
                    self.resources.append({
                        "element": tag.lower(),
                        "attribute": attribute,
                        "resource_type": resource_type,
                        "category": category,
                        "url": resource_url,
                        "occurrence_index": str(self._resource_counts[resource_key]),
                    })


class CryptoScanner:
    def __init__(self, timeout: int = 10, session: Optional[requests.Session] = None) -> None:
        self.timeout = timeout
        self.session = session or requests.Session()
        if not session:
            self.session.headers.update({"User-Agent": "vuln-scanner/1.0"})

    def scan_url(self, url: str, params: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        findings = []
        parsed = urlparse(url)
        print(f"Running crypto checks on: {url}")

        findings.extend(self._check_http_usage(url, parsed))

        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
        except requests.RequestException as exc:
            print(f"Failed to fetch {url} for crypto checks: {exc}")
            return findings

        findings.extend(self._check_hsts(url, resp, parsed))
        findings.extend(self._check_cookie_security(url, resp, parsed))
        findings.extend(self._check_sensitive_data(url, resp))
        findings.extend(self._check_mixed_content(url, resp, parsed))

        if parsed.scheme == 'https':
            findings.extend(self._check_tls_config(url, parsed))
        if parsed.scheme == 'http':
            findings.extend(self._check_https_redirect(url))

        return findings

    def scan_form(self, form_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        action = form_data.get('action', '')
        method = (form_data.get('method') or 'GET').upper()
        if method == 'POST' and action.startswith('http://'):
            return [{
                'vulnerable': True,
                'type': 'crypto-http-form-submission',
                'param': 'form-action',
                'payload': 'N/A',
                'evidence': f'POST form submits data over unencrypted HTTP: {action}',
                'confidence': 95,
                'url': action,
            }]
        return []

    def _check_http_usage(self, url, parsed):
        if parsed.scheme == 'http':
            return [{
                'vulnerable': True,
                'type': 'crypto-plaintext-http',
                'param': 'scheme',
                'payload': 'N/A',
                'evidence': 'Site served over unencrypted HTTP. Traffic visible to network attackers.',
                'confidence': 100,
                'url': url,
            }]
        return []

    def _check_https_redirect(self, url):
        findings = []
        https_url = url.replace('http://', 'https://', 1)
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
            loc = resp.headers.get('Location', '')
            if resp.status_code not in (301, 302, 307, 308) or 'https://' not in loc:
                try:
                    self.session.get(https_url, timeout=self.timeout)
                    findings.append({
                        'vulnerable': True,
                        'type': 'crypto-no-https-redirect',
                        'param': 'redirect',
                        'payload': 'N/A',
                        'evidence': f'HTTP does not redirect to HTTPS. HTTPS available at {https_url}.',
                        'confidence': 90,
                        'url': url,
                    })
                except Exception:
                    pass
        except requests.RequestException:
            pass
        return findings

    def _check_hsts(self, url, resp, parsed):
        if parsed.scheme != 'https':
            return []
        hsts = resp.headers.get('Strict-Transport-Security', '')
        if not hsts:
            return [{
                'vulnerable': True,
                'type': 'crypto-missing-hsts',
                'param': 'Strict-Transport-Security',
                'payload': 'N/A',
                'evidence': 'HSTS header absent. HTTP downgrade (MITM) attacks possible.',
                'confidence': 90,
                'severity': 'low',
                'finding_status': 'observation',
                'url': url,
            }]
        match = re.search(r'max-age\s*=\s*(\d+)', hsts, re.IGNORECASE)
        if match and int(match.group(1)) < 31536000:
            return [{
                'vulnerable': True,
                'type': 'crypto-weak-hsts',
                'param': 'Strict-Transport-Security',
                'payload': 'N/A',
                'evidence': f'HSTS max-age={match.group(1)}s < 31536000s (1 year). Short duration weakens protection.',
                'confidence': 80,
                'url': url,
            }]
        return []

    def _check_cookie_security(self, url, resp, parsed):
        findings = []
        keywords = {'session', 'sess', 'auth', 'token', 'jwt', 'login', 'user', 'id'}
        raw_sc = resp.headers.get('Set-Cookie', '').lower()

        for cookie in resp.cookies:
            name_lower = cookie.name.lower()
            if not any(kw in name_lower for kw in keywords):
                continue

            issues = []
            rest = getattr(cookie, '_rest', {}) or {}

            if not cookie.secure and parsed.scheme == 'https':
                issues.append('missing Secure flag')

            if not (rest.get('HttpOnly') or rest.get('httponly') or 'httponly' in raw_sc):
                issues.append('missing HttpOnly flag (JS-accessible)')

            samesite = rest.get('SameSite') or rest.get('samesite') or ''
            if not samesite:
                issues.append('missing SameSite attribute')
            elif samesite.lower() == 'none' and not cookie.secure:
                issues.append('SameSite=None without Secure')

            if issues:
                findings.append({
                    'vulnerable': True,
                    'type': 'crypto-insecure-cookie',
                    'param': cookie.name,
                    'payload': 'N/A',
                    'evidence': f'Cookie "{cookie.name}": {"; ".join(issues)}',
                    'confidence': 85,
                    'url': url,
                })
        return findings

    def _check_sensitive_data(self, url, resp):
        ct = resp.headers.get('Content-Type', '').lower()
        if not any(t in ct for t in ['html', 'json', 'text', 'xml']):
            return []
        text = resp.text or ''
        for pattern, description in SENSITIVE_DATA_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                return [{
                    'vulnerable': False,
                    'type': 'crypto-sensitive-data-exposure',
                    'param': 'response-body',
                    'payload': 'N/A',
                    'title': 'Potential sensitive-data pattern in response',
                    'description': (
                        'The response matched a sensitive-data pattern. The matched value is '
                        'redacted and whether it is synthetic test data or live data is unverified.'
                    ),
                    'impact': (
                        'Disclosure impact cannot be established until the data owner confirms '
                        'whether the matched value is genuine sensitive data.'
                    ),
                    'evidence': (
                        f'{description}. A response-body pattern matched; the matched value is redacted.'
                    ),
                    'confidence': 80,
                    'severity': 'not_assessed',
                    'finding_status': 'potential',
                    'validation_status': 'not_validated',
                    'metadata': {
                        'data_classification': 'unverified',
                        'sensitive_value_redacted': True,
                    },
                    'url': url,
                }]
        return []

    def _check_mixed_content(self, url, resp, parsed):
        if parsed.scheme != 'https':
            return []
        if 'html' not in resp.headers.get('Content-Type', '').lower():
            return []
        source_url = str(getattr(resp, "url", "") or url)
        parser = _MixedContentResourceParser(source_url)
        parser.feed(resp.text or "")
        return [
            {
                "type": "crypto-potential-mixed-content",
                "title": "Potential mixed-content resource",
                "severity": "informational",
                "finding_status": "potential",
                "rule_id": f"SECURITY-MIXED-CONTENT-{resource['category'].upper()}",
                "param": resource["attribute"],
                "payload": "N/A",
                "evidence": (
                    f"Static HTML references an HTTP {resource['resource_type']} via "
                    f"<{resource['element']} {resource['attribute']}>; browser request "
                    "outcome was not observed."
                ),
                "confidence": 35,
                "url": url,
                "source_page_url": source_url,
                "resource_url": resource["url"],
                "original_request_url": resource["url"],
                "final_request_url": None,
                "browser_request_status": "not_observed",
                "evidence_source": "static_html",
                "detection_classification": "potential",
                "resource_type": resource["resource_type"],
                "element": resource["element"],
                "metadata": {
                    "rule_id": f"SECURITY-MIXED-CONTENT-{resource['category'].upper()}",
                    "finding_status": "potential",
                    "evidence_source": "static_html",
                    "resource_type": resource["resource_type"],
                    "element": resource["element"],
                    "source_page_url": source_url,
                    "resource_url": resource["url"],
                    "original_request_url": resource["url"],
                    "final_request_url": None,
                    "browser_request_status": "not_observed",
                    "detection_classification": "potential",
                    "occurrence_index": resource["occurrence_index"],
                },
            }
            for resource in parser.resources
        ]

    def _check_tls_config(self, url, parsed):
        findings = []
        host = parsed.hostname
        port = parsed.port or 443

        # Test for deprecated TLS 1.0
        if hasattr(ssl, 'PROTOCOL_TLSv1'):
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((host, port), timeout=self.timeout) as s:
                    with ctx.wrap_socket(s, server_hostname=host):
                        findings.append({
                            'vulnerable': True,
                            'type': 'crypto-weak-tls-version',
                            'param': 'tls-version',
                            'payload': 'TLS 1.0',
                            'evidence': 'Server accepts deprecated TLS 1.0. Minimum: TLS 1.2.',
                            'confidence': 95,
                            'url': url,
                        })
            except (ssl.SSLError, OSError):
                pass

        # Certificate validity + cipher check
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=self.timeout) as s:
                with ctx.wrap_socket(s, server_hostname=host) as tls:
                    cipher = tls.cipher()
                    if cipher:
                        for weak in WEAK_CIPHERS:
                            if weak.upper() in cipher[0].upper():
                                findings.append({
                                    'vulnerable': True,
                                    'type': 'crypto-weak-cipher',
                                    'param': 'tls-cipher',
                                    'payload': cipher[0],
                                    'evidence': f'Weak cipher: {cipher[0]}. Use AES-GCM or ChaCha20.',
                                    'confidence': 85,
                                    'url': url,
                                })
                                break
        except ssl.SSLCertVerificationError as e:
            findings.append({
                'vulnerable': True,
                'type': 'crypto-invalid-certificate',
                'param': 'tls-certificate',
                'payload': 'N/A',
                'evidence': f'Certificate validation failed: {str(e)[:120]}',
                'confidence': 95,
                'url': url,
            })
        except (OSError, ssl.SSLError):
            pass

        return findings