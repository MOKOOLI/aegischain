"""Cryptographic approval tokens with bounded lifetime and replay protection.

This module provides an HMAC-SHA256 approval primitive. It does not itself
authorize network access, execute tools, or replace a human approval workflow.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any, Mapping

_MAX_LIFETIME_SECONDS = 300
_CLOCK_SKEW_SECONDS = 30
_NONCE_RE = re.compile(r"^[0-9a-f]{64}$")
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
_CLAIM_KEYS = frozenset({
    "schema_version", "action", "scope", "issued_at", "expires_at", "nonce"
})


class ApprovalError(ValueError):
    """An approval token failed cryptographic or policy validation."""


@dataclass(frozen=True, slots=True)
class ApprovalClaims:
    action: str
    scope: str
    issued_at: int
    expires_at: int
    nonce: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "action": self.action,
            "scope": self.scope,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
        }


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) < 32:
        raise ApprovalError("approval HMAC key must contain at least 32 bytes")


def create_approval_token(
    *,
    key: bytes,
    action: str,
    scope: str,
    issued_at: int | None = None,
    expires_at: int | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Create a signed, short-lived approval envelope.

    The caller must protect and provision the shared HMAC key out-of-band.
    """
    _validate_key(key)
    now = int(time.time()) if issued_at is None else issued_at
    expiry = now + _MAX_LIFETIME_SECONDS if expires_at is None else expires_at
    token_nonce = secrets.token_hex(32) if nonce is None else nonce
    claims = ApprovalClaims(action, scope, now, expiry, token_nonce)
    _validate_claims(claims.to_dict())
    if expiry <= now or expiry - now > _MAX_LIFETIME_SECONDS:
        raise ApprovalError("approval lifetime must be between 1 and 300 seconds")
    signature = hmac.new(key, _canonical_json(claims.to_dict()), hashlib.sha256).hexdigest()
    return {"claims": claims.to_dict(), "signature": signature}


def _validate_claims(claims: Any) -> ApprovalClaims:
    if not isinstance(claims, dict) or set(claims) != _CLAIM_KEYS:
        raise ApprovalError("approval claims have an invalid schema")
    if claims.get("schema_version") != "1.0":
        raise ApprovalError("unsupported approval schema")
    for field in ("action", "scope"):
        value = claims.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > 512:
            raise ApprovalError(f"approval {field} is invalid")
        if any(ord(char) < 32 for char in value):
            raise ApprovalError(f"approval {field} contains control characters")
    for field in ("issued_at", "expires_at"):
        if isinstance(claims.get(field), bool) or not isinstance(claims.get(field), int):
            raise ApprovalError(f"approval {field} must be an integer Unix timestamp")
    nonce = claims.get("nonce")
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise ApprovalError("approval nonce must be 32 bytes of lowercase hexadecimal")
    return ApprovalClaims(
        action=claims["action"],
        scope=claims["scope"],
        issued_at=claims["issued_at"],
        expires_at=claims["expires_at"],
        nonce=nonce,
    )


class SQLiteNonceStore:
    """Durable, transactionally consumed nonces in a trusted local directory.

    The database directory must be writable only by the AegisChain service
    account. SQLite's BEGIN IMMEDIATE serializes competing consumers.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if self.path.is_symlink():
            raise ApprovalError("nonce database must not be a symlink")
        if not self.path.parent.exists() or not self.path.parent.is_dir():
            raise ApprovalError("nonce database parent directory must already exist")

    def consume(self, nonce: str, expires_at: int, *, now: int) -> bool:
        if not _NONCE_RE.fullmatch(nonce):
            raise ApprovalError("nonce format is invalid")
        if self.path.is_symlink():
            raise ApprovalError("nonce database must not be a symlink")
        connection: sqlite3.Connection | None = None
        try:
            existed = self.path.exists()
            connection = sqlite3.connect(self.path, timeout=5, isolation_level=None)
            if not existed:
                try:
                    self.path.chmod(0o600)
                except OSError:
                    pass
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS consumed_nonces ("
                "nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"
            )
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM consumed_nonces WHERE expires_at < ?", (now,))
            try:
                connection.execute(
                    "INSERT INTO consumed_nonces(nonce, expires_at) VALUES (?, ?)",
                    (nonce, expires_at),
                )
            except sqlite3.IntegrityError:
                connection.execute("ROLLBACK")
                return False
            connection.execute("COMMIT")
            return True
        except sqlite3.Error:
            if connection is not None and connection.in_transaction:
                connection.execute("ROLLBACK")
            raise ApprovalError("durable nonce storage is unavailable") from None
        finally:
            if connection is not None:
                connection.close()


def verify_and_consume_approval(
    token: Mapping[str, Any],
    *,
    key: bytes,
    expected_action: str,
    expected_scope: str,
    nonce_store: SQLiteNonceStore,
    now: int | None = None,
) -> ApprovalClaims:
    """Verify signature, exact action/scope, time bounds, then atomically consume nonce."""
    _validate_key(key)
    current = int(time.time()) if now is None else now
    if not isinstance(token, Mapping) or set(token) != {"claims", "signature"}:
        raise ApprovalError("approval envelope has an invalid schema")
    claims = _validate_claims(token["claims"])
    signature = token["signature"]
    if not isinstance(signature, str) or not _SIGNATURE_RE.fullmatch(signature):
        raise ApprovalError("approval signature format is invalid")
    expected = hmac.new(key, _canonical_json(claims.to_dict()), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise ApprovalError("approval signature verification failed")
    if claims.action != expected_action or claims.scope != expected_scope:
        raise ApprovalError("approval does not match the requested action and scope")
    if claims.issued_at > current + _CLOCK_SKEW_SECONDS:
        raise ApprovalError("approval issue time is in the future")
    if claims.expires_at <= current:
        raise ApprovalError("approval has expired")
    if claims.expires_at <= claims.issued_at or claims.expires_at - claims.issued_at > _MAX_LIFETIME_SECONDS:
        raise ApprovalError("approval lifetime exceeds policy")
    if not nonce_store.consume(claims.nonce, claims.expires_at, now=current):
        raise ApprovalError("approval nonce has already been consumed")
    return claims
