"""
Guardian mode management — MONITOR vs BLOCK.

Manages the proxy's enforcement mode and broadcasts mode changes
to all connected WebSocket clients.

Modes:
    MONITOR: All traffic passes through. Threats detected and logged only.
    BLOCK: Critical/high threats are blocked. Tool calls rejected with error.
"""

import threading
from typing import Optional

MODE_MONITOR = "monitor"
MODE_BLOCK = "block"
VALID_MODES = {MODE_MONITOR, MODE_BLOCK}


class Guardian:
    """Manages the Guardian enforcement mode."""

    def __init__(self, default_mode: str = MODE_MONITOR):
        if default_mode not in VALID_MODES:
            raise ValueError(f"Invalid mode: {default_mode}. Must be one of {VALID_MODES}")
        self._mode = default_mode
        self._lock = threading.Lock()
        self._blocked_count = 0
        self._allowed_count = 0

    @property
    def mode(self) -> str:
        """Get current mode."""
        with self._lock:
            return self._mode

    def set_mode(self, mode: str) -> dict:
        """
        Set the Guardian mode.

        Args:
            mode: "monitor" or "block"

        Returns:
            Status dict with current mode and stats.
        """
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid mode: {mode}. Must be one of {VALID_MODES}")

        with self._lock:
            old_mode = self._mode
            self._mode = mode

            return {
                "mode": self._mode,
                "previous_mode": old_mode,
                "changed": old_mode != mode,
                "blocked_count": self._blocked_count,
                "allowed_count": self._allowed_count,
            }

    def should_block(self, severity: str) -> bool:
        """
        Check if a threat with given severity should be blocked.

        Only blocks in BLOCK mode for critical/high threats.
        """
        with self._lock:
            if self._mode != MODE_BLOCK:
                self._allowed_count += 1
                return False

            if severity in ("critical", "high"):
                self._blocked_count += 1
                return True

            self._allowed_count += 1
            return False

    def get_stats(self) -> dict:
        """Get Guardian statistics."""
        with self._lock:
            return {
                "mode": self._mode,
                "blocked_count": self._blocked_count,
                "allowed_count": self._allowed_count,
            }
