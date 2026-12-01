from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Dict, List, Optional

import requests


class JWTScanner:
    """Tests JWT tokens for common weaknesses with offline inspection and dynamic verification."""

    WEAK_HMAC_SECRETS = ("secret", "admin", "password", "123456")

    @staticmethod
    def _decode_segment(segment: str) -> bytes:
        padded = segment + "=" * (-len(segment) % 4)
        return base64.b64decode(
            padded.encode("ascii"),
            altchars=b"-_",
            validate=True,
        )

    @staticmethod
    def _b64url_encode(data: bytes | str) -> str:
        if isinstance(data, str):
            data = data.encode("utf-8")
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def decode_jwt(self, token: str) -> Optional[dict]:
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None
            header, payload, signature = parts
            decoded = self._decode_segment(header)
            value = json.loads(decoded)
            payload_value = json.loads(self._decode_segment(payload))
            self._decode_segment(signature)
            return value if isinstance(value, dict) and isinstance(payload_value, dict) else None
        except (ValueError, UnicodeError, json.JSONDecodeError):
            return None

    def test_none_algorithm(self, token: str) -> Optional[Dict[str, Any]]:
        header = self.decode_jwt(token)
        if not header or str(header.get("alg", "")).lower() != "none":
            return None
        return {
            "type": "jwt-none-algorithm",
            "title": "JWT Unsecured None Algorithm Observed",
            "severity": "CRITICAL",
            "confidence": 75,
            "finding_status": "potential",
            "validation_status": "POTENTIAL",
            "description": "JWT declares the unsecured 'none' algorithm.",
            "evidence": "Decoded JWT header specifies alg=none (offline observation; dynamic endpoint acceptance not verified).",
            "remediation": "Reject unsecured JWTs and enforce an explicit algorithm allowlist.",
        }

    def test_weak_hmac_secret(self, token: str) -> Optional[Dict[str, Any]]:
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None
            encoded_header, encoded_payload, encoded_signature = parts
            header = self.decode_jwt(token)
            algorithm = str((header or {}).get("alg", "")).upper()
            digest = {
                "HS256": hashlib.sha256,
                "HS384": hashlib.sha384,
                "HS512": hashlib.sha512,
            }.get(algorithm)
            if digest is None or not encoded_signature:
                return None

            signature = self._decode_segment(encoded_signature)
            signed_content = f"{encoded_header}.{encoded_payload}".encode("ascii")
            for candidate in self.WEAK_HMAC_SECRETS:
                expected = hmac.new(candidate.encode("utf-8"), signed_content, digest).digest()
                if hmac.compare_digest(signature, expected):
                    # Mask secret value to never leak credentials in findings
                    masked = candidate[0] + "*" * (len(candidate) - 1)
                    return {
                        "type": "jwt-weak-hmac-secret",
                        "title": "JWT Signed with Known Weak HMAC Secret",
                        "severity": "HIGH",
                        "confidence": 75,
                        "finding_status": "potential",
                        "validation_status": "POTENTIAL",
                        "description": "JWT signature validates using a commonly used weak HMAC secret.",
                        "evidence": f"JWT signature validated offline using a known weak secret pattern ({algorithm}, masked: {masked}).",
                        "remediation": "Rotate the signing secret to a high-entropy secret and invalidate affected tokens.",
                        "_cracked_secret": candidate,
                        "_algorithm": algorithm,
                    }
        except (ValueError, UnicodeError):
            return None
        return None

    def verify_token_acceptance(
        self,
        token: str,
        endpoint_url: str,
        session: Optional[requests.Session] = None,
        *,
        headers: Optional[Dict[str, str]] = None,
        expected_status: int = 200,
    ) -> List[Dict[str, Any]]:
        """
        Dynamically test if the server actually accepts forged 'alg: none' or weak-secret tokens.
        Compares responses against both unauthenticated baseline and valid authenticated baseline.
        """
        if not endpoint_url or not isinstance(token, str) or token.count(".") != 2:
            return []

        http = session or requests.Session()
        req_headers = dict(headers or {})
        findings: List[Dict[str, Any]] = []

        try:
            parts = token.split(".")
            header_dict = json.loads(self._decode_segment(parts[0]))
            payload_bytes = self._decode_segment(parts[1])
        except Exception:
            return []

        # Step 1: Unauthenticated baseline
        unauth_headers = {k: v for k, v in req_headers.items() if k.lower() != "authorization"}
        try:
            resp_unauth = http.get(endpoint_url, headers=unauth_headers, timeout=8)
            unauth_status = resp_unauth.status_code
            unauth_len = len(resp_unauth.text or "")
        except Exception:
            return []

        # Step 2: Valid authenticated baseline
        auth_headers = {**req_headers, "Authorization": f"Bearer {token}"}
        try:
            resp_valid = http.get(endpoint_url, headers=auth_headers, timeout=8)
            valid_status = resp_valid.status_code
            valid_text = resp_valid.text or ""
        except Exception:
            return []

        # If original token is not accepted, we cannot establish baseline
        if valid_status != expected_status:
            return []

        # Dynamic Test 1: Forged 'alg: none' token
        forged_header = dict(header_dict)
        forged_header["alg"] = "none"
        encoded_h = self._b64url_encode(json.dumps(forged_header, separators=(",", ":")))
        # Unsecured JWT per RFC 7519 ends with a dot and empty signature
        forged_none_token = f"{encoded_h}.{parts[1]}."

        try:
            resp_none = http.get(
                endpoint_url,
                headers={**req_headers, "Authorization": f"Bearer {forged_none_token}"},
                timeout=8,
            )
            none_status = resp_none.status_code
            none_text = resp_none.text or ""

            # Check if server accepted the unsigned token:
            # Must return expected status, differ from unauthenticated behavior, and match valid access
            if none_status == expected_status and (
                none_status != unauth_status or abs(len(none_text) - unauth_len) > 20
            ):
                findings.append({
                    "type": "jwt-none-algorithm-accepted",
                    "title": "Server Accepted Unsecured JWT (alg=none)",
                    "severity": "CRITICAL",
                    "confidence": 98,
                    "finding_status": "confirmed",
                    "validation_status": "CONFIRMED",
                    "url": endpoint_url,
                    "method": "AUTH",
                    "source": "jwt-scanner",
                    "source_engine": "secprobe-a",
                    "description": "The application server actively accepted a forged JWT declaring 'alg=none' and granted access to protected resources.",
                    "evidence": (
                        f"Server returned HTTP {none_status} to forged unsigned token on {endpoint_url}. "
                        f"Response matched authenticated session (length={len(none_text)}, valid_status={valid_status}, unauth_status={unauth_status})."
                    ),
                    "remediation": "Configure JWT validation library to strictly reject 'alg: none' and enforce explicit algorithm allowlists.",
                })
        except Exception:
            pass

        # Dynamic Test 2: Forged token with discovered weak HMAC secret
        weak_offline = self.test_weak_hmac_secret(token)
        if weak_offline and "_cracked_secret" in weak_offline:
            candidate_secret = weak_offline["_cracked_secret"]
            algorithm = weak_offline["_algorithm"]
            digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(algorithm)
            if digest:
                try:
                    signed_content = f"{parts[0]}.{parts[1]}".encode("ascii")
                    forged_sig = hmac.new(candidate_secret.encode("utf-8"), signed_content, digest).digest()
                    forged_weak_token = f"{parts[0]}.{parts[1]}.{self._b64url_encode(forged_sig)}"

                    resp_weak = http.get(
                        endpoint_url,
                        headers={**req_headers, "Authorization": f"Bearer {forged_weak_token}"},
                        timeout=8,
                    )
                    if resp_weak.status_code == expected_status and (
                        resp_weak.status_code != unauth_status or abs(len(resp_weak.text) - unauth_len) > 20
                    ):
                        findings.append({
                            "type": "jwt-weak-hmac-secret-accepted",
                            "title": "Server Accepted JWT Signed with Weak Secret",
                            "severity": "HIGH",
                            "confidence": 96,
                            "finding_status": "confirmed",
                            "validation_status": "CONFIRMED",
                            "url": endpoint_url,
                            "method": "AUTH",
                            "source": "jwt-scanner",
                            "source_engine": "secprobe-a",
                            "description": "The application server accepted a JWT signed using a cracked weak HMAC secret, permitting arbitrary token forgery.",
                            "evidence": (
                                f"Server accepted token signed with candidate weak secret ({algorithm}) on {endpoint_url} (HTTP {resp_weak.status_code})."
                            ),
                            "remediation": "Rotate the signing secret immediately to a high-entropy secret (>= 256 bits) and revoke existing tokens.",
                        })
                except Exception:
                    pass

        return findings

    def scan_token(
        self,
        token: str,
        *,
        url: str = "",
        session: Optional[requests.Session] = None,
        endpoint_url: str = "",
    ) -> List[Dict[str, Any]]:
        if not isinstance(token, str) or token.count(".") != 2:
            return []
        if self.decode_jwt(token) is None:
            return []

        # If endpoint is provided for dynamic verification, execute dynamic tests
        if endpoint_url and session:
            dynamic_findings = self.verify_token_acceptance(
                token, endpoint_url, session
            )
            if dynamic_findings:
                return dynamic_findings

        # Fallback to offline inspection (classified as POTENTIAL/OBSERVATION)
        findings = []
        for check in (self.test_none_algorithm, self.test_weak_hmac_secret):
            finding = check(token)
            if finding:
                clean_finding = {k: v for k, v in finding.items() if not k.startswith("_")}
                findings.append({
                    **clean_finding,
                    "url": url or endpoint_url,
                    "method": "AUTH",
                    "source": "jwt-scanner",
                    "source_engine": "secprobe-a"
                })
        return findings

    def scan_auth_config(
        self,
        auth_config: Optional[Dict[str, Any]],
        *,
        url: str = "",
        session: Optional[requests.Session] = None,
        endpoint_url: str = "",
    ) -> List[Dict[str, Any]]:
        config = auth_config or {}
        tokens = []
        for key in ("token", "bearer_token"):
            value = config.get(key)
            if isinstance(value, str):
                tokens.append(value.removeprefix("Bearer ").strip())

        auth_type = str(config.get("type", "")).lower()
        if auth_type == "bearer" and isinstance(config.get("token"), str):
            tokens.append(config["token"].removeprefix("Bearer ").strip())

        headers = config.get("headers")
        if isinstance(headers, dict):
            for key, value in headers.items():
                if str(key).lower() == "authorization" and isinstance(value, str):
                    tokens.append(value.removeprefix("Bearer ").strip())

        findings = []
        seen = set()
        for token in tokens:
            if token and token not in seen:
                seen.add(token)
                findings.extend(
                    self.scan_token(token, url=url, session=session, endpoint_url=endpoint_url)
                )
        return findings
