"""IDOR (Insecure Direct Object Reference) scanner module.

Provides an `IDORScanner` that manipulates numeric object references in query
parameters and REST-style path segments, and supports dual-session cross-user
authorization matrix verification to eliminate false positives on public resources.
"""
from __future__ import annotations

from difflib import SequenceMatcher
import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlsplit, urlunsplit

import requests


PUBLIC_CATALOG_PARAMS = {
    "page", "limit", "offset", "category", "cat", "sort", "order_by",
    "filter", "per_page", "tab", "view", "p", "size", "count",
    "start", "max", "dir", "direction",
}

PRIVATE_ID_KEYWORDS = (
    "user_id", "account_id", "profile_id", "order_id", "invoice_id",
    "customer_id", "member_id", "record_id", "doc_id", "document_id",
    "tenant_id", "user", "account", "profile", "invoice", "customer",
    "member", "order", "document", "record",
)


class IDORScanner:
    """IDOR scanner supporting heuristic single-session discovery and dual-session cross-user verification."""

    def __init__(
        self,
        timeout: int = 10,
        session: Optional[requests.Session] = None,
        auth_profiles: Optional[List[Any]] = None,
        session_b: Optional[requests.Session] = None,
    ) -> None:
        self.timeout = timeout
        self.session = session or requests.Session()
        if not session:
            self.session.headers.update({"User-Agent": "vuln-scanner/1.0"})
        self.session_b = session_b
        self.auth_profiles = list(auth_profiles or [])

    def verify_cross_user_idor(
        self,
        url: str,
        params: Dict[str, Any],
        user_a_session: requests.Session,
        user_b_session: requests.Session,
        param_name: str,
        object_id: str,
        user_a_marker: str = "",
    ) -> Optional[Dict[str, Any]]:
        """
        Verify whether User B can access User A's private resource.
        Requires two distinct authenticated sessions (User A and User B).
        """
        test_params = dict(params)
        test_params[param_name] = str(object_id)

        try:
            resp_a = user_a_session.get(url, params=test_params, timeout=self.timeout)
            if resp_a.status_code != 200:
                return None
            profile_a = self._build_response_profile(resp_a.text or "")
        except requests.RequestException:
            return None

        try:
            resp_b = user_b_session.get(url, params=test_params, timeout=self.timeout)
            status_b = resp_b.status_code
            text_b = resp_b.text or ""
            profile_b = self._build_response_profile(text_b)
        except requests.RequestException:
            return None

        # If User B is properly blocked, no IDOR exists
        if status_b in (401, 403, 404) or profile_b["denied"]:
            return None

        # If User B receives 200 with User A's data: cross-user authorization failure
        similarity = SequenceMatcher(None, profile_a["structure"], profile_b["structure"]).ratio()
        user_a_data_reflected = bool(user_a_marker and user_a_marker.lower() in text_b.lower())

        if status_b == 200 and (user_a_data_reflected or similarity >= 0.85):
            return {
                "vulnerable": True,
                "type": "idor",
                "title": "Insecure Direct Object Reference (Cross-User Access Confirmed)",
                "param": param_name,
                "payload": str(object_id),
                "evidence": (
                    f"Cross-user IDOR confirmed: User B accessed User A's private resource "
                    f"({param_name}={object_id}) and received HTTP 200 with matching private data "
                    f"(template similarity={similarity:.2f})."
                ),
                "confidence": 95,
                "finding_status": "confirmed",
                "validation_status": "CONFIRMED",
                "original_value": str(object_id),
                "url": url,
            }

        return None

    def scan_url(self, url: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Scan a URL for potential IDOR vulnerabilities."""
        findings: List[Dict[str, Any]] = []

        numeric_params = self._extract_numeric_params(params)
        path_candidate = self._extract_path_candidate(url)
        if not numeric_params and not path_candidate:
            return findings

        # If two sessions are configured, run dual-session cross-user verification
        if self.session_b is not None:
            for param, orig_value in numeric_params.items():
                verified = self.verify_cross_user_idor(
                    url, params, self.session, self.session_b, param, str(orig_value)
                )
                if verified:
                    findings.append(verified)
            if path_candidate:
                verified = self.verify_cross_user_idor(
                    url, params, self.session, self.session_b,
                    f"path:{path_candidate['label']}", str(path_candidate["value"])
                )
                if verified:
                    findings.append(verified)
            if findings:
                return findings

        # Single-session heuristic fallback
        try:
            baseline_resp = self.session.get(url, params=params, timeout=self.timeout)
            baseline_text = baseline_resp.text or ""
            baseline_status = baseline_resp.status_code
            baseline_profile = self._build_response_profile(baseline_text)
        except requests.RequestException as exc:
            print(f"Failed to fetch baseline for {url}: {exc}")
            return findings

        for param, orig_value in numeric_params.items():
            try:
                orig_int = int(orig_value)
            except ValueError:
                continue

            for cand in self._candidate_ids(orig_int):
                if cand == orig_int:
                    continue
                vuln = self._test_id_manipulation(
                    url,
                    param,
                    orig_int,
                    str(cand),
                    params,
                    baseline_status,
                    baseline_profile,
                )
                if vuln:
                    findings.append(vuln)
                    break

        if path_candidate:
            orig_int = int(path_candidate["value"])
            for cand in self._candidate_ids(orig_int):
                if cand == orig_int:
                    continue
                vuln = self._test_path_manipulation(
                    url,
                    params,
                    path_candidate,
                    orig_int,
                    str(cand),
                    baseline_status,
                    baseline_profile,
                )
                if vuln:
                    findings.append(vuln)
                    break

        return findings

    async def scan_url_async(self, url: str, params: Dict[str, Any], http) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        numeric_params = self._extract_numeric_params(params)
        path_candidate = self._extract_path_candidate(url)
        if not numeric_params and not path_candidate:
            return findings

        baseline_resp = await http.get(url, params=params)
        if not baseline_resp:
            return findings

        baseline_text = baseline_resp.text or ""
        baseline_status = baseline_resp.status
        baseline_profile = self._build_response_profile(baseline_text)

        for param, orig_value in numeric_params.items():
            try:
                orig_int = int(orig_value)
            except ValueError:
                continue

            for cand in self._candidate_ids(orig_int):
                if cand == orig_int:
                    continue
                vuln = await self._test_id_async(
                    url,
                    param,
                    orig_int,
                    str(cand),
                    params,
                    baseline_status,
                    baseline_profile,
                    http,
                )
                if vuln:
                    findings.append(vuln)
                    break

        if path_candidate:
            orig_int = int(path_candidate["value"])
            for cand in self._candidate_ids(orig_int):
                if cand == orig_int:
                    continue
                vuln = await self._test_path_async(
                    url,
                    params,
                    path_candidate,
                    orig_int,
                    str(cand),
                    baseline_status,
                    baseline_profile,
                    http,
                )
                if vuln:
                    findings.append(vuln)
                    break

        return findings

    async def _test_id_async(
        self,
        url,
        param_name,
        original_id,
        candidate_id,
        params,
        baseline_status,
        baseline_profile,
        http,
    ):
        mutated = params.copy()
        mutated[param_name] = candidate_id
        try:
            resp = await http.get(url, params=mutated)
            if not resp:
                return None
            text = resp.text or ""
            status = resp.status
            return self._analyze_candidate(
                param_name,
                original_id,
                candidate_id,
                baseline_status,
                baseline_profile,
                status,
                text,
            )
        except Exception:
            return None

    async def _test_path_async(
        self,
        url,
        params,
        path_candidate,
        original_id,
        candidate_id,
        baseline_status,
        baseline_profile,
        http,
    ):
        mutated_url = self._replace_path_segment(url, path_candidate["index"], candidate_id)
        try:
            resp = await http.get(mutated_url, params=params)
            if not resp:
                return None
            text = resp.text or ""
            status = resp.status
            return self._analyze_candidate(
                f"path:{path_candidate['label']}",
                original_id,
                candidate_id,
                baseline_status,
                baseline_profile,
                status,
                text,
            )
        except Exception:
            return None

    def _candidate_ids(self, original_id: int) -> List[int]:
        return [original_id + 1, max(original_id - 1, -999999999), original_id + 10, 999, 9999]

    def _extract_numeric_params(self, params: Dict[str, Any]) -> Dict[str, str]:
        numeric = {}
        for key, value in params.items():
            if value is None:
                continue
            string_value = str(value).strip()
            if re.fullmatch(r"\d+", string_value) and self._is_likely_id_param(key):
                numeric[key] = string_value
        return numeric

    def _extract_path_candidate(self, url: str) -> Optional[Dict[str, Any]]:
        parsed = urlsplit(url)
        segments = [segment for segment in parsed.path.split("/") if segment]
        if len(segments) < 2:
            return None

        candidate = segments[-1]
        container = segments[-2].lower()
        if not re.fullmatch(r"\d+", candidate):
            return None
        if not self._is_likely_id_param(container):
            return None

        return {"index": len(segments) - 1, "value": candidate, "label": container}

    def _replace_path_segment(self, url: str, segment_index: int, new_value: str) -> str:
        parsed = urlsplit(url)
        segments = [segment for segment in parsed.path.split("/") if segment]
        if segment_index >= len(segments):
            return url
        segments[segment_index] = str(new_value)
        new_path = "/" + "/".join(segments)
        return urlunsplit((parsed.scheme, parsed.netloc, new_path, parsed.query, parsed.fragment))

    def _test_id_manipulation(
        self,
        url: str,
        param_name: str,
        original_id: int,
        candidate_id: str,
        params: Dict[str, Any],
        baseline_status: int,
        baseline_profile: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        mutated = params.copy()
        mutated[param_name] = candidate_id

        try:
            resp = self.session.get(url, params=mutated, timeout=self.timeout)
            text = resp.text or ""
            status = resp.status_code
            finding = self._analyze_candidate(
                param_name,
                original_id,
                candidate_id,
                baseline_status,
                baseline_profile,
                status,
                text,
            )
            if finding:
                return finding
        except requests.RequestException:
            pass

        return None

    def _test_path_manipulation(
        self,
        url: str,
        params: Dict[str, Any],
        path_candidate: Dict[str, Any],
        original_id: int,
        candidate_id: str,
        baseline_status: int,
        baseline_profile: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        mutated_url = self._replace_path_segment(url, path_candidate["index"], candidate_id)

        try:
            resp = self.session.get(mutated_url, params=params, timeout=self.timeout)
            text = resp.text or ""
            status = resp.status_code
            finding = self._analyze_candidate(
                f"path:{path_candidate['label']}",
                original_id,
                candidate_id,
                baseline_status,
                baseline_profile,
                status,
                text,
            )
            if finding:
                return finding
        except requests.RequestException:
            pass

        return None

    def _is_likely_id_param(self, name: str) -> bool:
        lowered = (name or "").lower()
        if lowered in PUBLIC_CATALOG_PARAMS:
            return False
        if any(lowered.endswith(suffix) for suffix in ("_page", "_limit", "_offset", "_sort")):
            return False
        if lowered == "id":
            return True
        return any(keyword in lowered for keyword in PRIVATE_ID_KEYWORDS)

    def _build_response_profile(self, text: str) -> Dict[str, Any]:
        lowered = (text or "").lower()
        structure = re.sub(r"\b\d+\b", "#", lowered)
        structure = re.sub(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", "<email>", structure)
        structure = re.sub(r"\s+", " ", structure)
        return {
            "text": text or "",
            "length": len(text or ""),
            "structure": structure[:4000],
            "denied": self._looks_like_error(text or ""),
            "artifacts": self._extract_identity_artifacts(text or ""),
        }

    def _extract_identity_artifacts(self, text: str) -> Set[str]:
        artifacts: Set[str] = set()

        for email in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text):
            artifacts.add(f"email:{email.lower()}")

        patterns = [
            r"(?i)\b(username|user|email|name|account|customer|owner)\b\s*[:=]\s*([^\n<]{1,80})",
            r"(?i)\b(profile|account|order|invoice|document|record)\s*#?\s*(\d{1,12})",
            r'(?i)"(id|user_id|account_id|order_id|invoice_id|profile_id)"\s*:\s*"?([A-Za-z0-9_.@-]{1,80})"?',
            r'(?i)"(username|email|name|owner|customer)"\s*:\s*"([^"]{1,80})"',
        ]
        for pattern in patterns:
            for key, value in re.findall(pattern, text):
                cleaned = re.sub(r"\s+", " ", value).strip(" '\"\t\r\n")
                if cleaned:
                    artifacts.add(f"{key.lower()}:{cleaned.lower()[:80]}")

        return artifacts

    def _looks_like_error(self, text: str) -> bool:
        lowered = (text or "").lower()
        error_words = [
            "not found", "404", "forbidden", "error", "unauthorized",
            "access denied", "permission denied", "invalid", "does not exist",
        ]
        return any(word in lowered for word in error_words)

    def _analyze_candidate(
        self,
        param_name: str,
        original_id: int,
        candidate_id: str,
        baseline_status: int,
        baseline_profile: Dict[str, Any],
        candidate_status: int,
        candidate_text: str,
    ) -> Optional[Dict[str, Any]]:
        if candidate_status != 200:
            return None

        candidate_profile = self._build_response_profile(candidate_text)
        if candidate_profile["denied"]:
            return None
        if candidate_profile["text"] == baseline_profile["text"]:
            return None

        similarity = SequenceMatcher(
            None,
            baseline_profile["structure"],
            candidate_profile["structure"],
        ).ratio()

        baseline_artifacts = baseline_profile["artifacts"]
        candidate_artifacts = candidate_profile["artifacts"]
        new_artifacts = candidate_artifacts - baseline_artifacts
        lost_artifacts = baseline_artifacts - candidate_artifacts
        artifact_change = bool(new_artifacts and lost_artifacts)

        candidate_mentions_new_id = re.search(
            rf"(?<!\d){re.escape(candidate_id)}(?!\d)",
            candidate_profile["text"],
        ) is not None
        baseline_mentions_original = re.search(
            rf"(?<!\d){re.escape(str(original_id))}(?!\d)",
            baseline_profile["text"],
        ) is not None

        if similarity < 0.55:
            return None

        evidence_parts = [
            f"Status: {candidate_status}",
            f"Template similarity: {similarity:.2f}",
        ]

        if artifact_change:
            sample_new = ", ".join(sorted(list(new_artifacts))[:3])
            sample_old = ", ".join(sorted(list(lost_artifacts))[:3])
            evidence_parts.append(f"Identity fields changed ({sample_old} -> {sample_new})")

        if candidate_mentions_new_id and baseline_mentions_original:
            evidence_parts.append(f"Object identifier changed from {original_id} to {candidate_id}")

        evidence_parts.append(
            "Note: single-session observation; cross-user authorization requires dual authenticated profiles"
        )

        # Without two authenticated profiles, single-session observation is capped at POTENTIAL
        return {
            "vulnerable": True,
            "type": "idor",
            "title": "Potential Insecure Direct Object Reference (Single-Session Observation)",
            "param": param_name,
            "payload": str(candidate_id),
            "evidence": ", ".join(evidence_parts),
            "confidence": 65,
            "finding_status": "potential",
            "validation_status": "POTENTIAL",
            "original_value": str(original_id),
        }
