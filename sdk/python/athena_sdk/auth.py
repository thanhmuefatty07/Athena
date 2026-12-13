"""HMAC-SHA256 authentication & crawl webhook verification helpers (stdlib only)."""

from __future__ import annotations

import hashlib
import hmac
import re
import time

_TENANT_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _as_bytes(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError("expected str or bytes")


def validate_tenant_id(tenant_id: str) -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise ValueError(
            "tenant_id must be 1..=64 ASCII characters matching [A-Za-z0-9._:-]"
        )
    return tenant_id


def sign_hmac_bearer_token(
    secret: str | bytes,
    tenant_id: str,
    issued_at_unix_s: int | None = None,
) -> str:
    """Issues `<tenant_id>.<issued_at_unix_s>.<hmac_sha256_hex>` matching `athena-mcp`."""
    secret_bytes = _as_bytes(secret)
    if len(secret_bytes) < 16:
        raise ValueError("HMAC auth secret must be at least 16 bytes")
    tenant = validate_tenant_id(tenant_id)
    ts = int(time.time()) if issued_at_unix_s is None else int(issued_at_unix_s)
    if ts < 0:
        raise ValueError("issued_at_unix_s must be non-negative")
    payload = f"{tenant}.{ts}"
    mac = hmac.new(secret_bytes, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{mac}"


def sign_tenant_header(secret: str | bytes, tenant_id: str) -> str:
    """Issues hex HMAC-SHA256 for `X-Athena-Tenant` / `X-Athena-Signature` headers."""
    secret_bytes = _as_bytes(secret)
    if len(secret_bytes) < 16:
        raise ValueError("HMAC auth secret must be at least 16 bytes")
    tenant = validate_tenant_id(tenant_id)
    payload = f"x-athena-tenant:{tenant}".encode("utf-8")
    return hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()


def sign_webhook_payload(
    secret: str | bytes,
    timestamp_unix_s: int,
    body: bytes | str,
) -> str:
    """Produces `t=<unix_s>,v1=<hmac_sha256_hex>` matching `athena-gateway` webhooks."""
    secret_bytes = _as_bytes(secret)
    body_bytes = _as_bytes(body)
    ts = int(timestamp_unix_s)
    signed = f"{ts}.".encode("ascii") + body_bytes
    mac = hmac.new(secret_bytes, signed, hashlib.sha256).hexdigest()
    return f"t={ts},v1={mac}"


def verify_webhook_signature(
    secret: str | bytes,
    signature_header: str,
    body: bytes | str,
    *,
    now_unix_s: int | None = None,
    max_skew_secs: int = 300,
) -> bool:
    """Constant-time verification of `X-Athena-Signature: t=<unix_s>,v1=<hex>` with replay window."""
    if not isinstance(signature_header, str) or not signature_header.strip():
        return False
    if max_skew_secs < 0:
        return False

    secret_bytes = _as_bytes(secret)
    if not secret_bytes:
        return False
    body_bytes = _as_bytes(body)

    ts_raw: str | None = None
    sig_v1: str | None = None
    for part in signature_header.split(","):
        trimmed = part.strip()
        if trimmed.startswith("t="):
            if ts_raw is not None:
                return False
            ts_raw = trimmed[2:]
        elif trimmed.startswith("v1="):
            if sig_v1 is not None:
                return False
            sig_v1 = trimmed[3:]

    if ts_raw is None or sig_v1 is None:
        return False
    if not ts_raw.isdigit() or not _HEX64_RE.match(sig_v1):
        return False

    ts = int(ts_raw)
    now = int(time.time()) if now_unix_s is None else int(now_unix_s)
    if abs(now - ts) > max_skew_secs:
        return False

    signed = f"{ts}.".encode("ascii") + body_bytes
    expected = hmac.new(secret_bytes, signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_v1.lower())
