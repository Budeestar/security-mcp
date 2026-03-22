"""
Audit Logger — Persistent JSONL audit trail for forensics and compliance.

Writes every event (tool calls, threats, mode changes) to a JSONL file.
Supports log rotation, size limits, and machine-readable export.

Security:
    - Atomic writes (write + flush per entry)
    - File rotation prevents unbounded disk usage
    - Sensitive data redacted before logging
    - Rotation is atomic (rename, not copy)
"""

import json
import os
import time
import logging
import threading
from pathlib import Path
from typing import Optional, IO
from datetime import datetime, timezone

logger = logging.getLogger("crossfire.audit")

# Fields to redact in audit logs
REDACT_FIELDS = {
    "password", "passwd", "secret", "token", "api_key",
    "apikey", "auth_token", "access_token", "private_key",
    "_hmac_signature", "_hmac_nonce",
}

# Maximum single line size (prevent memory issues from huge events)
MAX_LINE_SIZE = 100_000  # 100KB


class AuditLogger:
    """
    Append-only JSONL audit logger with rotation.

    Each line is a complete JSON object with:
        - All event fields
        - audit_timestamp: When the entry was written
        - audit_seq: Sequential audit sequence number
    """

    def __init__(
        self,
        path: str = "./crossfire-audit.jsonl",
        max_size_mb: int = 100,
        rotate: bool = True,
        max_rotated_files: int = 5,
        enabled: bool = True,
    ):
        self._path = Path(path)
        self._max_size_bytes = max_size_mb * 1024 * 1024
        self._rotate = rotate
        self._max_rotated_files = max_rotated_files
        self._enabled = enabled
        self._lock = threading.Lock()
        self._seq = 0
        self._file: Optional[IO] = None
        self._current_size = 0

        if enabled:
            self._open()

    def _open(self) -> None:
        """Open the audit log file for appending."""
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(self._path, "a", encoding="utf-8")
            self._current_size = self._path.stat().st_size if self._path.exists() else 0
            logger.info(f"Audit log opened: {self._path} ({self._current_size} bytes)")
        except Exception as e:
            logger.error(f"Failed to open audit log {self._path}: {e}")
            self._enabled = False

    def log(self, event: dict, event_type: str = "event") -> None:
        """
        Write an event to the audit log.

        Args:
            event: Event data to log.
            event_type: Category label (event, threat, mode_change, startup, shutdown).
        """
        if not self._enabled or self._file is None:
            return

        with self._lock:
            try:
                self._seq += 1
                entry = {
                    "audit_seq": self._seq,
                    "audit_type": event_type,
                    "audit_timestamp": datetime.now(timezone.utc).isoformat(),
                    **_redact_sensitive(event),
                }

                line = json.dumps(entry, default=str, separators=(",", ":"))

                # Safety: truncate extremely large entries
                if len(line) > MAX_LINE_SIZE:
                    line = line[:MAX_LINE_SIZE - 50] + ',"_truncated":true}'

                self._file.write(line + "\n")
                self._file.flush()
                self._current_size += len(line) + 1

                # Check if rotation needed
                if self._rotate and self._current_size >= self._max_size_bytes:
                    self._rotate_log()

            except Exception as e:
                logger.error(f"Audit log write failed: {e}")

    def log_threat(self, event: dict) -> None:
        """Log a threat event."""
        self.log(event, event_type="threat")

    def log_startup(self, info: dict) -> None:
        """Log proxy/dashboard startup."""
        self.log(info, event_type="startup")

    def log_shutdown(self, info: dict) -> None:
        """Log proxy/dashboard shutdown."""
        self.log(info, event_type="shutdown")

    def log_policy_action(self, action: dict) -> None:
        """Log a policy enforcement action."""
        self.log(action, event_type="policy_action")

    def log_mode_change(self, change: dict) -> None:
        """Log a guardian mode change."""
        self.log(change, event_type="mode_change")

    def _rotate_log(self) -> None:
        """Rotate the audit log file."""
        try:
            if self._file:
                self._file.close()
                self._file = None

            # Rotate existing files
            for i in range(self._max_rotated_files - 1, 0, -1):
                src = self._path.with_suffix(f".jsonl.{i}")
                dst = self._path.with_suffix(f".jsonl.{i + 1}")
                if src.exists():
                    if i + 1 >= self._max_rotated_files:
                        src.unlink()  # Delete oldest
                    else:
                        src.rename(dst)

            # Rename current to .1
            rotated = self._path.with_suffix(".jsonl.1")
            if self._path.exists():
                self._path.rename(rotated)

            # Reopen fresh file
            self._open()
            logger.info(f"Audit log rotated: {self._path}")

        except Exception as e:
            logger.error(f"Audit log rotation failed: {e}")
            # Try to reopen anyway
            self._open()

    def export_json(self, output_path: str, since: Optional[float] = None) -> int:
        """
        Export audit log entries as a JSON array.

        Args:
            output_path: Path to write the JSON export.
            since: Only export entries after this Unix timestamp.

        Returns:
            Number of entries exported.
        """
        entries = []
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                        if since:
                            ts = entry.get("audit_timestamp", "")
                            # Simple string comparison works for ISO timestamps
                            entry_time = entry.get("_original_timestamp", 0)
                            if isinstance(entry_time, (int, float)) and entry_time < since:
                                continue
                        entries.append(entry)
                    except json.JSONDecodeError:
                        continue

            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(entries, f, indent=2, default=str)

            return len(entries)
        except Exception as e:
            logger.error(f"Audit export failed: {e}")
            return 0

    def export_csv(self, output_path: str) -> int:
        """
        Export audit log as CSV (flattened).

        Returns:
            Number of entries exported.
        """
        import csv

        entries = []
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            if not entries:
                return 0

            # Collect all keys
            all_keys = set()
            for entry in entries:
                all_keys.update(_flatten_keys(entry))

            sorted_keys = sorted(all_keys)

            with open(output_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=sorted_keys, extrasaction="ignore")
                writer.writeheader()
                for entry in entries:
                    flat = _flatten_dict(entry)
                    writer.writerow(flat)

            return len(entries)
        except Exception as e:
            logger.error(f"CSV export failed: {e}")
            return 0

    def close(self) -> None:
        """Close the audit log file."""
        with self._lock:
            if self._file:
                try:
                    self._file.flush()
                    self._file.close()
                except Exception:
                    pass
                self._file = None

    def __del__(self):
        self.close()

    @property
    def entry_count(self) -> int:
        """Get the current sequence number (approx entry count)."""
        return self._seq

    @property
    def file_size_bytes(self) -> int:
        """Get current log file size."""
        return self._current_size


def _redact_sensitive(data: dict, depth: int = 0) -> dict:
    """
    Redact sensitive fields from event data.

    Security: Prevents secrets from being written to audit logs.
    """
    if depth > 5:
        return data

    result = {}
    for key, value in data.items():
        key_lower = key.lower()
        if any(rf in key_lower for rf in REDACT_FIELDS):
            result[key] = "[REDACTED]"
        elif isinstance(value, dict):
            result[key] = _redact_sensitive(value, depth + 1)
        elif isinstance(value, list):
            result[key] = [
                _redact_sensitive(item, depth + 1) if isinstance(item, dict) else item
                for item in value
            ]
        else:
            result[key] = value
    return result


def _flatten_keys(d: dict, prefix: str = "") -> set[str]:
    """Get all keys from a potentially nested dict, flattened with dots."""
    keys = set()
    for k, v in d.items():
        full_key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            keys.update(_flatten_keys(v, full_key))
        else:
            keys.add(full_key)
    return keys


def _flatten_dict(d: dict, prefix: str = "") -> dict:
    """Flatten a nested dict with dot-separated keys."""
    result = {}
    for k, v in d.items():
        full_key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            result.update(_flatten_dict(v, full_key))
        elif isinstance(v, list):
            result[full_key] = json.dumps(v, default=str)
        else:
            result[full_key] = v
    return result
