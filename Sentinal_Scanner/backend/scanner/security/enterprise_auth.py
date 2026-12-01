from __future__ import annotations

import functools
import hmac
import ipaddress
import json
import os

from flask import g, jsonify, request
from scanner.core.config import get_product_env

API_KEYS = {
    "secprobe_sec_key_123": {"role": "admin", "tenant_id": "org_secprobe_hq", "org": "SecProbe A"},
    "acme_corp_key_999": {"role": "scanner", "tenant_id": "org_acme_corp", "org": "AcmeCorp"},
    "cicd_pipeline_key_456": {"role": "scanner", "tenant_id": "org_acme_corp", "org": "AcmeCorp"},
}

_LOOPBACK_ADDRESSES = {"127.0.0.1", "::1"}


def enterprise_auth_enabled():
    return get_product_env("SECPROBE_ENTERPRISE_AUTH", "").strip().lower() in {
        "1", "true", "yes", "on"
    }


def require_api_key(allowed_roles=["admin", "scanner"]):
    """Decorator to enforce API key authentication, RBAC, and Tenant isolation."""

    def decorator(f):
        @functools.wraps(f)
        def wrapped(*args, **kwargs):
            if not enterprise_auth_enabled():
                g.user = {"role": "admin", "tenant_id": "org_secprobe_hq", "org": "SecProbe A"}
                g.tenant_id = "org_secprobe_hq"
                g.role = "admin"
                return f(*args, **kwargs)

            api_key = request.headers.get("X-API-KEY")
            allowed_keys = configured_api_keys()
            if not api_key or api_key not in allowed_keys:
                return jsonify({"error": "Invalid or missing API Key"}), 401

            user_context = _api_key_context(api_key)
            if user_context["role"] not in allowed_roles:
                return jsonify({"error": "Forbidden: Insufficient permissions"}), 403

            g.user = user_context
            g.tenant_id = user_context["tenant_id"]
            g.role = user_context["role"]
            return f(*args, **kwargs)

        return wrapped

    return decorator


def _api_key_context(api_key):
    configured_contexts = get_product_env("SECPROBE_API_KEY_CONTEXTS", "")
    if configured_contexts:
        try:
            contexts = json.loads(configured_contexts)
        except json.JSONDecodeError:
            contexts = {}
        context = contexts.get(api_key) if isinstance(contexts, dict) else None
        if isinstance(context, dict):
            role = context.get("role")
            tenant_id = context.get("tenant_id")
            if (
                role in {"admin", "scanner"}
                and isinstance(tenant_id, str)
                and tenant_id
                and len(tenant_id) <= 255
            ):
                return {
                    "role": role,
                    "tenant_id": tenant_id,
                    "org": str(context.get("org") or "Configured tenant"),
                }
    return API_KEYS.get(api_key) or {
        "role": "scanner",
        "tenant_id": get_product_env("SECPROBE_API_TENANT_ID", "org_secprobe_hq"),
        "org": "Configured tenant",
    }


def _loopback_bind_configured():
    host = os.environ.get("SCANNER_HOST", "127.0.0.1").strip().lower()
    if host in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def require_integration_admin(f):
    """Require a verified server-side admin credential in every deployment mode."""

    @functools.wraps(f)
    def wrapped(*args, **kwargs):
        api_key = request.headers.get("X-API-KEY", "")
        if not api_key:
            return jsonify({"error": "Authentication is required."}), 401

        if enterprise_auth_enabled():
            if api_key not in configured_api_keys():
                return jsonify({"error": "Invalid or missing API Key"}), 401
            user_context = _api_key_context(api_key)
        else:
            if os.environ.get("SECPROBE_ENVIRONMENT", "").strip().lower() == "production":
                return jsonify({"error": "Administrator authentication is not configured."}), 503
            if (
                os.environ.get("SECPROBE_ENABLE_DEV_INTEGRATION_AUTH", "").strip().lower()
                not in {"1", "true", "yes", "on"}
                or not _loopback_bind_configured()
            ):
                return jsonify({"error": "Administrator authentication is not configured."}), 503
            expected_key = os.environ.get("SECPROBE_DEV_INTEGRATION_ADMIN_KEY", "")
            if len(expected_key) < 32:
                return jsonify({"error": "Administrator authentication is not configured."}), 503
            if not hmac.compare_digest(api_key, expected_key):
                return jsonify({"error": "Invalid or missing API Key"}), 401
            user_context = {
                "role": "admin",
                "tenant_id": os.environ.get(
                    "SECPROBE_DEV_INTEGRATION_TENANT_ID",
                    "org_secprobe_hq",
                ),
                "org": "Local development",
            }

        if user_context.get("role") != "admin":
            return jsonify({"error": "Forbidden: Administrator permission required."}), 403

        g.user = user_context
        g.tenant_id = user_context["tenant_id"]
        g.role = user_context["role"]
        return f(*args, **kwargs)

    return wrapped


def is_local_request():
    forwarded_headers = ("Forwarded", "X-Forwarded-For", "X-Real-IP")
    return (
        request.remote_addr in _LOOPBACK_ADDRESSES
        and not any(request.headers.get(header) for header in forwarded_headers)
    )


def configured_api_keys():
    raw_keys = get_product_env("SECPROBE_API_KEYS", "")
    return {key.strip() for key in raw_keys.split(",") if key.strip()}


def socket_user_context(auth=None):
    if not enterprise_auth_enabled():
        if not is_local_request():
            return None
        return {"role": "admin", "tenant_id": "org_secprobe_hq", "org": "SecProbe A"}

    auth = auth if isinstance(auth, dict) else {}
    api_key = auth.get("api_key") or request.headers.get("X-API-KEY")
    if not api_key or api_key not in configured_api_keys():
        return None
    return _api_key_context(api_key)
