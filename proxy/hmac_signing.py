"""
HMAC Event Signing — Cryptographic integrity for proxy↔dashboard events.

Signs every event with HMAC-SHA256 (or SHA384/SHA512) using a shared secret.
The dashboard verifies signatures to prevent:
    - Event injection by unauthorized processes
    - Event tampering in transit
    - Replay attacks (via nonce + timestamp)

Security:
    - Uses hmac.compare_digest for constant-time comparison
    - Nonce prevents replay attacks
    - Timestamp validation rejects stale events (±60s window)
    - Secret never logged or included in events
"""

import hmac
import hashlib
import json
import time
import secrets
import logging
from typing import Optional

logger = logging.getLogger("crossfire.hmac")

# Maximum age for a signed event (seconds)
MAX_EVENT_AGE_SECONDS = 60

# Nonce cache size (prevent replay within the age window)
MAX_NONCE_CACHE = 10000


class EventSigner:
    """Sign events with HMAC for integrity verification."""

    def __init__(self, secret: str, algorithm: str = "sha256"):
        if not secret:
            raise ValueError("HMAC secret must not be empty")
        self._secret = secret.encode("utf-8")
        self._algorithm = algorithm
        self._hash_func = getattr(hashlib, algorithm, None)
        if self._hash_func is None:
            raise ValueError(f"Unsupported HMAC algorithm: {algorithm}")

    def sign_event(self, event: dict) -> dict:
        """
        Add HMAC signature, nonce, and timestamp to an event.

        Returns a new dict with _hmac_signature, _hmac_nonce, _hmac_timestamp fields.
        """
        signed = dict(event)
        signed["_hmac_nonce"] = secrets.token_hex(16)
        signed["_hmac_timestamp"] = time.time()

        # Create canonical representation for signing
        canonical = self._canonicalize(signed)
        signature = hmac.new(
            self._secret, canonical, self._hash_func
        ).hexdigest()

        signed["_hmac_signature"] = signature
        return signed

    def verify_event(self, event: dict) -> bool:
        """
        Verify the HMAC signature on an event.

        Returns True if signature is valid, False otherwise.
        """
        signature = event.get("_hmac_signature")
        if not signature:
            logger.warning("Event has no HMAC signature")
            return False

        # Check timestamp freshness
        timestamp = event.get("_hmac_timestamp", 0)
        age = abs(time.time() - timestamp)
        if age > MAX_EVENT_AGE_SECONDS:
            logger.warning(f"Event signature too old: {age:.1f}s")
            return False

        # Reconstruct expected signature
        check_event = {k: v for k, v in event.items() if k != "_hmac_signature"}
        canonical = self._canonicalize(check_event)
        expected = hmac.new(
            self._secret, canonical, self._hash_func
        ).hexdigest()

        # Constant-time comparison
        return hmac.compare_digest(signature, expected)

    def _canonicalize(self, event: dict) -> bytes:
        """
        Create a canonical byte representation of an event for signing.

        Sorts keys to ensure deterministic output regardless of dict ordering.
        Excludes the signature field itself.
        """
        # Remove signature field for canonical form
        clean = {k: v for k, v in event.items() if k != "_hmac_signature"}
        return json.dumps(clean, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


class EventVerifier:
    """Verify HMAC signatures on received events with replay protection."""

    def __init__(self, secret: str, algorithm: str = "sha256"):
        if not secret:
            raise ValueError("HMAC secret must not be empty")
        self._signer = EventSigner(secret, algorithm)
        self._seen_nonces: set[str] = set()
        self._nonce_timestamps: list[tuple[float, str]] = []

    def verify(self, event: dict) -> tuple[bool, str]:
        """
        Verify an event's HMAC signature with replay protection.

        Returns:
            (is_valid, reason) tuple.
        """
        # Check for required fields
        if "_hmac_signature" not in event:
            return False, "missing_signature"

        if "_hmac_nonce" not in event:
            return False, "missing_nonce"

        if "_hmac_timestamp" not in event:
            return False, "missing_timestamp"

        # Check replay (nonce reuse)
        nonce = event["_hmac_nonce"]
        self._cleanup_nonces()
        if nonce in self._seen_nonces:
            return False, "replay_detected"

        # Verify signature
        if not self._signer.verify_event(event):
            return False, "invalid_signature"

        # Record nonce
        self._seen_nonces.add(nonce)
        self._nonce_timestamps.append((time.time(), nonce))

        return True, "valid"

    def _cleanup_nonces(self) -> None:
        """Remove expired nonces to prevent unbounded memory growth."""
        cutoff = time.time() - MAX_EVENT_AGE_SECONDS * 2
        expired = []
        for ts, nonce in self._nonce_timestamps:
            if ts < cutoff:
                expired.append((ts, nonce))
                self._seen_nonces.discard(nonce)

        for item in expired:
            self._nonce_timestamps.remove(item)

        # Hard cap on cache size
        if len(self._seen_nonces) > MAX_NONCE_CACHE:
            # Remove oldest half
            to_remove = len(self._nonce_timestamps) // 2
            for _, nonce in self._nonce_timestamps[:to_remove]:
                self._seen_nonces.discard(nonce)
            self._nonce_timestamps = self._nonce_timestamps[to_remove:]
