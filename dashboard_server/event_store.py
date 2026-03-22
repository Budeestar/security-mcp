"""
In-memory event store with search, filter, and FIFO eviction.

Security:
    - Bounded buffer (max 10,000 events) to prevent memory exhaustion
    - Thread-safe via threading.Lock
    - Event IDs are server-assigned (not client-controlled)
"""

import threading
import time
from typing import Optional
from collections import deque

# Security: Maximum events in store
MAX_EVENTS = 10_000


class EventStore:
    """Thread-safe in-memory event log with filtering capabilities."""

    def __init__(self, max_events: int = MAX_EVENTS):
        self._events: deque[dict] = deque(maxlen=max_events)
        self._lock = threading.Lock()
        self._event_counter = 0
        self._servers: dict[str, dict] = {}  # server_name -> server info
        self._threat_count = 0
        self._total_calls = 0

    def add_event(self, event: dict) -> dict:
        """
        Add an event to the store.

        Assigns a sequential store_id if not present.
        Updates server statistics.

        Returns:
            The event with store metadata added.
        """
        with self._lock:
            self._event_counter += 1
            event["store_id"] = self._event_counter
            event["stored_at"] = time.time()

            # Update server statistics
            server_name = event.get("server", "unknown")
            if server_name not in self._servers:
                self._servers[server_name] = {
                    "name": server_name,
                    "tool_count": 0,
                    "threat_count": 0,
                    "total_calls": 0,
                    "tools": [],
                    "status": "active",
                    "first_seen": time.time(),
                    "last_seen": time.time(),
                }

            server = self._servers[server_name]
            server["last_seen"] = time.time()

            if event.get("type") == "request":
                server["total_calls"] += 1
                self._total_calls += 1

            if event.get("threats"):
                server["threat_count"] += len(event["threats"])
                self._threat_count += len(event["threats"])

            if event.get("tools_discovered"):
                server["tools"] = event["tools_discovered"]
                server["tool_count"] = len(event["tools_discovered"])

            if event.get("tool_poisoning"):
                server["status"] = "compromised"
            elif event.get("threats"):
                if server["status"] != "compromised":
                    server["status"] = "suspicious"

            self._events.append(event)
            return event

    def get_events(
        self,
        server: Optional[str] = None,
        method: Optional[str] = None,
        severity: Optional[str] = None,
        event_type: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
        since_id: Optional[int] = None,
    ) -> list[dict]:
        """
        Get events with optional filters.

        Args:
            server: Filter by server name.
            method: Filter by method name.
            severity: Filter by minimum severity.
            event_type: Filter by event type (request/response).
            limit: Maximum events to return.
            offset: Offset for pagination.
            since_id: Only return events after this store_id.

        Returns:
            List of matching events, newest first.
        """
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}

        with self._lock:
            filtered = list(self._events)

        # Apply filters
        if since_id is not None:
            filtered = [e for e in filtered if e.get("store_id", 0) > since_id]

        if server:
            filtered = [e for e in filtered if e.get("server") == server]

        if method:
            filtered = [
                e for e in filtered
                if e.get("method") == method or e.get("request_method") == method
            ]

        if event_type:
            filtered = [e for e in filtered if e.get("type") == event_type]

        if severity:
            min_sev = severity_order.get(severity, 0)
            filtered = [
                e for e in filtered
                if severity_order.get(e.get("severity", ""), 0) >= min_sev
            ]

        # Sort newest first
        filtered.sort(key=lambda e: e.get("store_id", 0), reverse=True)

        # Paginate
        return filtered[offset : offset + limit]

    def get_servers(self) -> list[dict]:
        """Get status information for all known servers."""
        with self._lock:
            return list(self._servers.values())

    def get_stats(self) -> dict:
        """Get aggregate statistics."""
        with self._lock:
            return {
                "total_events": len(self._events),
                "total_calls": self._total_calls,
                "total_threats": self._threat_count,
                "active_servers": len(self._servers),
                "server_names": list(self._servers.keys()),
            }

    def clear(self) -> None:
        """Clear all events (for testing or reset)."""
        with self._lock:
            self._events.clear()
            self._servers.clear()
            self._event_counter = 0
            self._threat_count = 0
            self._total_calls = 0
