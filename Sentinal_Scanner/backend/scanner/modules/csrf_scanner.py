"""
CSRF (Cross-Site Request Forgery) scanner module.

Detects missing or weak CSRF protection on forms that perform
state-changing operations.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

import requests


class CSRFScanner:
    """Scanner for CSRF vulnerabilities."""

    # Keywords whose presence in a field name strongly indicates a CSRF token.
    # Deliberately specific to avoid false negatives on unrelated 'token' fields.
    CSRF_FIELD_KEYWORDS = [
        'csrf',
        'xsrf',
        '_token',          # Laravel, Symfony
        'authenticity_token',  # Rails
        'anti_csrf',
        'anti-csrf',
        '__requestverificationtoken',  # ASP.NET
    ]

    SESSION_COOKIE_NAMES = {
        'session', 'sessionid', 'auth', 'token', 'jwt',
        'phpsessid', 'jsessionid', 'connect.sid', 'asp.net_sessionid',
        'sid', 'aspsessionid', 'remember_token',
    }

    # Pre-authentication form actions we skip — only exact path segments, not substrings.
    PREAUTH_PATH_SEGMENTS = {
        'login', 'logout', 'register', 'signin', 'signup', 'search', 'auth',
    }

    def __init__(self, timeout: int = 10, session: Optional[requests.Session] = None) -> None:
        self.timeout = timeout
        self.session = session or self._default_session()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan_form(self, form_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Analyse a parsed form for missing CSRF protection.

        Parameters
        ----------
        form_data:
            A dict with keys ``action`` (str URL), ``method`` (str),
            and ``inputs`` (list of dicts with at least a ``name`` key),
            and optional ``page_url`` (str URL of the host page).

        Returns
        -------
        List of finding dicts (empty when no issue is detected).
        """
        findings: List[Dict[str, Any]] = []

        action: Optional[str] = form_data.get("action")
        page_url: str = (
            form_data.get("page_url")
            or form_data.get("source_url")
            or form_data.get("url")
            or action
            or ""
        )
        method: str = (form_data.get("method") or "GET").upper()
        inputs: List[Dict[str, Any]] = form_data.get("inputs", [])

        if not action or not inputs:
            return findings

        # Only test state-changing methods
        if method not in {"POST", "PUT", "DELETE", "PATCH"}:
            return findings

        # Skip pre-auth / non-mutating forms — match on individual path segments
        # so that e.g. /account/login is skipped but /account/settings is NOT.
        if self._is_preauth_action(action):
            print(f"Skipping CSRF check for pre-auth/search form: {action}")
            return findings

        print(f"Testing form {action} for CSRF protection...")

        # --- Static check: does the form itself carry a CSRF token? ---
        if self._check_csrf_token(inputs):
            return findings  # Token present in form — no finding needed

        # --- Dynamic check: fetch the host page where form was rendered (NOT the POST action URL) ---
        target_page_to_fetch = page_url if page_url else action
        try:
            resp = self.session.get(target_page_to_fetch, timeout=self.timeout)
        except requests.RequestException as exc:
            print(f"Request failed during CSRF test for {target_page_to_fetch}: {exc}")
            return findings

        page_html: str = resp.text or ""

        if self._page_has_csrf_token(page_html):
            return findings  # Token injected dynamically — likely protected

        if self._has_samesite_protection(resp):
            return findings  # SameSite cookie defence in place

        # No protection found — record the finding
        auth_required = self._detect_auth_context(resp, page_html)
        confidence = 75 if auth_required else 60
        exploitability = (
            "Requires authenticated user and state-changing action without SameSite cookie restriction"
            if auth_required
            else "Authentication context unverified; manual validation recommended"
        )

        print(f"CSRF protection missing on {action} (auth_required={auth_required})")
        findings.append({
            "vulnerable": True,
            "type": "csrf",
            "title": f"State-Changing {method} Form Lacks Anti-CSRF Protection",
            "param": "form",
            "payload": "N/A",
            "evidence": (
                f"Form action '{action}' ({method}) lacks an anti-CSRF token on page '{target_page_to_fetch}'. "
                "No SameSite=Strict/Lax cookie defense was identified."
            ),
            "confidence": confidence,
            "finding_status": "potential",
            "validation_status": "POTENTIAL",
            "url": action,
            "page_url": page_url,
            "exploitability": exploitability,
            "auth_required": auth_required,
        })
        return findings

        return findings

    def scan_url(self, url: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        """CSRF is primarily a form-based vulnerability; URL scanning is a no-op."""
        return []

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _default_session() -> requests.Session:
        session = requests.Session()
        session.headers.update({"User-Agent": "vuln-scanner/1.0"})
        return session

    def _is_preauth_action(self, action: str) -> bool:
        """
        Return True only when a pre-auth keyword appears as a discrete path
        segment, avoiding false matches on substrings like /account/settings.
        """
        # Normalise to path only (strip query string / fragment)
        path = action.split("?")[0].split("#")[0].lower()
        
        segments = set()
        for s in path.split("/"):
            if s:
                # Strip the extension (e.g., 'login.asp' becomes 'login')
                base_name, _ = os.path.splitext(s)
                segments.add(base_name)
                
        return bool(segments & self.PREAUTH_PATH_SEGMENTS)

    def _check_csrf_token(self, inputs: List[Dict[str, Any]]) -> bool:
        """Return True if any form input looks like a CSRF token field."""
        for inp in inputs:
            name = inp.get("name", "").lower()
            if any(keyword in name for keyword in self.CSRF_FIELD_KEYWORDS):
                return True
        return False

    @staticmethod
    def _page_has_csrf_token(html: str) -> bool:
        """Return True if the page HTML contains recognisable CSRF token patterns."""
        patterns = [
            r'csrf[_-]?token',
            r'authenticity[_-]?token',
            r'anti[_-]?csrf',
            r'__requestverificationtoken',
            r'xsrf[_-]?token',
        ]
        for pattern in patterns:
            if re.search(pattern, html, re.IGNORECASE):
                return True
        return False

    def _has_samesite_protection(self, response: requests.Response) -> bool:
        """
        Return True if session-like cookies carry SameSite=Strict or
        SameSite=Lax, indicating a cookie-based CSRF defence is in place.
        """
        all_cookies = list(response.cookies) + list(self.session.cookies)
        session_cookies = [
            c for c in all_cookies
            if any(kw in c.name.lower() for kw in self.SESSION_COOKIE_NAMES)
        ]
        if not session_cookies:
            return False

        for cookie in session_cookies:
            rest = getattr(cookie, "_rest", {}) or {}
            samesite = (
                rest.get("SameSite")
                or rest.get("samesite")
                or getattr(cookie, "samesite", "")
                or ""
            ).lower()
            if samesite in {"strict", "lax"}:
                return True
        return False

    def _detect_auth_context(self, response: requests.Response, html_content: str) -> bool:
        """
        Return True when heuristics suggest the page lives behind authentication.

        Checks:
        - Presence of session-like cookies (including PHPSESSID, JSESSIONID, connect.sid, ASP.NET)
        - Auth-indicating keywords in the HTML
        - Protected URL path segments
        """
        # Session cookies
        all_cookies = list(response.cookies) + list(self.session.cookies)
        for cookie in all_cookies:
            if any(kw in cookie.name.lower() for kw in self.SESSION_COOKIE_NAMES):
                return True

        # Auth keywords in HTML
        auth_keywords = [
            'logout', 'sign out', 'my account', 'dashboard', 'profile',
            'settings', 'admin', 'logged in as',
        ]
        for keyword in auth_keywords:
            if re.search(re.escape(keyword), html_content, re.IGNORECASE):
                return True

        # Protected path segments
        protected_segments = {'/admin/', '/account/', '/profile/', '/settings/', '/dashboard/'}
        url = response.url
        if any(seg in url for seg in protected_segments):
            return True

        return False
