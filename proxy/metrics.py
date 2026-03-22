"""
Metrics Collector — Production observability for Crossfire.

Tracks key performance and security metrics:
    - Tool calls per server per minute
    - Threat detection rates and types
    - Proxy latency (IDE→server, server→IDE)
    - Dashboard broadcast success/failure rates
    - Memory usage and event store size
    - Gemini API call success/timeout rates

Security:
    - No PII in metrics
    - No tool arguments or content in metrics
    - Thread-safe counters
"""

import time
import threading
import logging
from typing import Optional
from collections import defaultdict
from dataclasses import dataclass, field

logger = logging.getLogger("crossfire.metrics")


@dataclass
class _Counter:
    """Thread-safe counter."""
    _value: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def increment(self, n: int = 1) -> None:
        with self._lock:
            self._value += n

    @property
    def value(self) -> int:
        with self._lock:
            return self._value

    def reset(self) -> int:
        with self._lock:
            v = self._value
            self._value = 0
            return v


class MetricsCollector:
    """Collects and exposes production metrics."""

    def __init__(self):
        self._lock = threading.Lock()
        self._start_time = time.time()

        # Counters
        self._total_requests = _Counter()
        self._total_responses = _Counter()
        self._total_threats = _Counter()
        self._total_blocked = _Counter()
        self._total_broadcast_ok = _Counter()
        self._total_broadcast_fail = _Counter()
        self._total_gemini_calls = _Counter()
        self._total_gemini_timeouts = _Counter()
        self._total_policy_blocks = _Counter()
        self._total_policy_allows = _Counter()

        # Per-server counters
        self._server_calls: dict[str, int] = defaultdict(int)
        self._server_threats: dict[str, int] = defaultdict(int)

        # Per-threat-type counters
        self._threat_types: dict[str, int] = defaultdict(int)

        # Latency tracking (rolling window)
        self._latencies: list[float] = []
        self._max_latency_samples = 1000

        # Health check info
        self._last_event_time: Optional[float] = None
        self._last_broadcast_time: Optional[float] = None
        self._errors: list[dict] = []
        self._max_errors = 100

    def record_request(self, server_name: str) -> None:
        """Record an incoming tool call request."""
        self._total_requests.increment()
        with self._lock:
            self._server_calls[server_name] += 1
            self._last_event_time = time.time()

    def record_response(self) -> None:
        """Record a tool call response."""
        self._total_responses.increment()

    def record_threat(self, server_name: str, threat_type: str, severity: str) -> None:
        """Record a detected threat."""
        self._total_threats.increment()
        with self._lock:
            self._server_threats[server_name] += 1
            self._threat_types[threat_type] += 1

    def record_blocked(self) -> None:
        """Record a blocked tool call."""
        self._total_blocked.increment()

    def record_broadcast(self, success: bool) -> None:
        """Record a dashboard broadcast attempt."""
        if success:
            self._total_broadcast_ok.increment()
            with self._lock:
                self._last_broadcast_time = time.time()
        else:
            self._total_broadcast_fail.increment()

    def record_gemini_call(self, success: bool, timed_out: bool = False) -> None:
        """Record a Gemini API call."""
        self._total_gemini_calls.increment()
        if timed_out:
            self._total_gemini_timeouts.increment()

    def record_policy_decision(self, action: str) -> None:
        """Record a policy engine decision."""
        if action == "block":
            self._total_policy_blocks.increment()
        else:
            self._total_policy_allows.increment()

    def record_latency(self, latency_ms: float) -> None:
        """Record message processing latency."""
        with self._lock:
            self._latencies.append(latency_ms)
            if len(self._latencies) > self._max_latency_samples:
                self._latencies = self._latencies[-self._max_latency_samples:]

    def record_error(self, error_type: str, detail: str) -> None:
        """Record a non-fatal error."""
        with self._lock:
            self._errors.append({
                "type": error_type,
                "detail": detail[:200],
                "timestamp": time.time(),
            })
            if len(self._errors) > self._max_errors:
                self._errors = self._errors[-self._max_errors:]

    def get_metrics(self) -> dict:
        """Get all metrics as a dict (for API endpoint)."""
        with self._lock:
            latencies = list(self._latencies)
            avg_latency = sum(latencies) / len(latencies) if latencies else 0
            p95_latency = sorted(latencies)[int(len(latencies) * 0.95)] if latencies else 0
            p99_latency = sorted(latencies)[int(len(latencies) * 0.99)] if latencies else 0

            return {
                "uptime_seconds": time.time() - self._start_time,
                "total_requests": self._total_requests.value,
                "total_responses": self._total_responses.value,
                "total_threats": self._total_threats.value,
                "total_blocked": self._total_blocked.value,
                "threat_rate": (
                    self._total_threats.value / max(self._total_requests.value, 1)
                ),
                "broadcast": {
                    "success": self._total_broadcast_ok.value,
                    "failed": self._total_broadcast_fail.value,
                    "success_rate": (
                        self._total_broadcast_ok.value /
                        max(self._total_broadcast_ok.value + self._total_broadcast_fail.value, 1)
                    ),
                },
                "gemini": {
                    "total_calls": self._total_gemini_calls.value,
                    "timeouts": self._total_gemini_timeouts.value,
                },
                "policy": {
                    "blocks": self._total_policy_blocks.value,
                    "allows": self._total_policy_allows.value,
                },
                "latency_ms": {
                    "avg": round(avg_latency, 2),
                    "p95": round(p95_latency, 2),
                    "p99": round(p99_latency, 2),
                    "samples": len(latencies),
                },
                "per_server": {
                    name: {
                        "calls": self._server_calls.get(name, 0),
                        "threats": self._server_threats.get(name, 0),
                    }
                    for name in set(list(self._server_calls.keys()) + list(self._server_threats.keys()))
                },
                "threat_types": dict(self._threat_types),
                "last_event_age": (
                    time.time() - self._last_event_time
                    if self._last_event_time else None
                ),
                "recent_errors": self._errors[-10:],
            }

    def health_check(self) -> dict:
        """
        Quick health check for monitoring/alerting.

        Returns:
            Dict with status ("healthy", "degraded", "unhealthy") and details.
        """
        issues = []

        # Check broadcast health
        broadcast_total = self._total_broadcast_ok.value + self._total_broadcast_fail.value
        if broadcast_total > 0:
            success_rate = self._total_broadcast_ok.value / broadcast_total
            if success_rate < 0.5:
                issues.append("Dashboard broadcast success rate below 50%")
            elif success_rate < 0.9:
                issues.append("Dashboard broadcast success rate below 90%")

        # Check if events are flowing
        with self._lock:
            if self._last_event_time:
                age = time.time() - self._last_event_time
                if age > 300:  # 5 minutes without events
                    issues.append(f"No events received for {age:.0f}s")

        # Check error rate
        with self._lock:
            recent_errors = [
                e for e in self._errors
                if time.time() - e["timestamp"] < 60
            ]
            if len(recent_errors) > 10:
                issues.append(f"{len(recent_errors)} errors in last 60s")

        if not issues:
            status = "healthy"
        elif len(issues) <= 1:
            status = "degraded"
        else:
            status = "unhealthy"

        return {
            "status": status,
            "issues": issues,
            "uptime_seconds": time.time() - self._start_time,
            "total_requests": self._total_requests.value,
            "total_threats": self._total_threats.value,
        }


# Global metrics instance
metrics = MetricsCollector()
