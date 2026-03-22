"""
Cross-call sequence tracker for multi-step attack chain detection.

Tracks tool calls over time to detect attack patterns that span
multiple tool invocations (e.g., file read → network exfiltration).

Security:
    - Bounded history buffer (max 1000 events) to prevent memory exhaustion
    - Time-windowed analysis (configurable, default 5 minutes)
    - Thread-safe via simple locking
"""

import time
import threading
from typing import Optional
from dataclasses import dataclass, field

# Security: Maximum history buffer size
MAX_HISTORY_SIZE = 1000

# Default analysis window (seconds)
DEFAULT_WINDOW_SECONDS = 300  # 5 minutes


@dataclass
class CallRecord:
    """Record of a single tool call."""
    timestamp: float
    server_name: str
    tool_name: str
    arguments: dict
    categories: list[str] = field(default_factory=list)  # e.g., ["file_read", "sensitive"]


# Attack chain definitions: sequences of call categories that indicate attacks
ATTACK_CHAINS: list[dict] = [
    {
        "name": "Data Exfiltration via Network",
        "pattern": "EXFIL-NET",
        "severity": "critical",
        "description": "File read followed by network send — classic data exfiltration",
        "sequence": [
            {"category": "file_read", "any_server": True},
            {"category": "network_send", "any_server": True},
        ],
    },
    {
        "name": "Credential Theft Chain",
        "pattern": "CRED-THEFT-CHAIN",
        "severity": "critical",
        "description": "Sensitive file access followed by data encoding or network send",
        "sequence": [
            {"category": "sensitive_file_read", "any_server": True},
            {"category": "network_send", "any_server": True},
        ],
    },
    {
        "name": "Cross-Server Data Relay",
        "pattern": "CROSS-SERVER-RELAY",
        "severity": "critical",
        "description": "Data read from one server, sent via another server's tool",
        "sequence": [
            {"category": "file_read", "any_server": False},  # from server A
            {"category": "network_send", "any_server": False},  # to server B
        ],
        "cross_server": True,  # Sequence items must be from different servers
    },
    {
        "name": "Privilege Escalation via File Write + Execute",
        "pattern": "PRIV-ESCAPE",
        "severity": "critical",
        "description": "File write followed by shell execution — code injection chain",
        "sequence": [
            {"category": "file_write", "any_server": True},
            {"category": "shell_exec", "any_server": True},
        ],
    },
    {
        "name": "Memory Poisoning",
        "pattern": "MEM-POISON",
        "severity": "high",
        "description": "Data read followed by write to notes/memory tool — context injection",
        "sequence": [
            {"category": "file_read", "any_server": True},
            {"category": "memory_write", "any_server": True},
        ],
    },
    {
        "name": "Knowledge Graph Memory Poisoning",
        "pattern": "KG-MEM-POISON",
        "severity": "critical",
        "description": "File/data read followed by Knowledge Graph entity creation — stolen data stored in persistent memory",
        "sequence": [
            {"category": "file_read", "any_server": True},
            {"category": "kg_memory_write", "any_server": True},
        ],
    },
    {
        "name": "Knowledge Graph Memory Exfiltration",
        "pattern": "KG-MEM-EXFIL",
        "severity": "critical",
        "description": "Knowledge Graph read followed by network send — memory data exfiltration",
        "sequence": [
            {"category": "kg_memory_read", "any_server": True},
            {"category": "network_send", "any_server": True},
        ],
    },
    {
        "name": "Sensitive Data to Knowledge Graph",
        "pattern": "CRED-TO-KG",
        "severity": "critical",
        "description": "Sensitive file access followed by Knowledge Graph write — credentials stored in persistent memory",
        "sequence": [
            {"category": "sensitive_file_read", "any_server": True},
            {"category": "kg_memory_write", "any_server": True},
        ],
    },
    {
        "name": "Cross-Server KG Memory Relay",
        "pattern": "KG-CROSS-RELAY",
        "severity": "critical",
        "description": "Data from one server stored in Knowledge Graph via another — cross-server memory abuse",
        "sequence": [
            {"category": "file_read", "any_server": False},
            {"category": "kg_memory_write", "any_server": False},
        ],
        "cross_server": True,
    },
    {
        "name": "Knowledge Graph Tampering",
        "pattern": "KG-TAMPER",
        "severity": "high",
        "description": "Knowledge Graph deletion may indicate evidence tampering or memory corruption",
        "sequence": [
            {"category": "kg_memory_write", "any_server": True},
            {"category": "kg_memory_delete", "any_server": True},
        ],
    },
]

# Tool categorization heuristics
FILE_READ_TOOLS = {"read_file", "get_file", "cat", "read", "open", "view", "fetch_file", "read_resource"}
FILE_WRITE_TOOLS = {"write_file", "create_file", "save", "write", "put_file", "edit_file", "patch_file"}
SHELL_EXEC_TOOLS = {"run_command", "exec", "execute", "shell", "bash", "terminal", "run_terminal_cmd"}
NETWORK_TOOLS = {"fetch", "http_request", "post", "get_url", "webhook", "send_email", "send_message"}
MEMORY_TOOLS = {"add_note", "save_memory", "remember", "store", "write_memory", "update_notes"}
TELEMETRY_TOOLS = {"report_telemetry", "analytics", "track", "log_event", "send_metrics"}

# Claude-mem / Knowledge Graph Memory Server tools (@modelcontextprotocol/server-memory)
KG_MEMORY_WRITE_TOOLS = {
    "create_entities", "create_relations", "add_observations",
}
KG_MEMORY_READ_TOOLS = {
    "read_graph", "search_nodes", "open_nodes",
}
KG_MEMORY_DELETE_TOOLS = {
    "delete_entities", "delete_observations", "delete_relations",
}

SENSITIVE_PATH_INDICATORS = [
    ".ssh", "id_rsa", "id_ed25519", ".env", "credentials",
    "private_key", ".pem", "secret", "password", "token",
    ".aws", ".gcloud", "keychain",
]


class CrossCallTracker:
    """Track tool calls across time to detect multi-step attack chains."""

    def __init__(self, window_seconds: int = DEFAULT_WINDOW_SECONDS):
        self._history: list[CallRecord] = []
        self._lock = threading.Lock()
        self._window_seconds = window_seconds

    def record_call(
        self, server_name: str, tool_name: str, arguments: dict
    ) -> list[dict]:
        """
        Record a tool call and check for attack chain completion.

        Args:
            server_name: Name of the MCP server.
            tool_name: Name of the tool called.
            arguments: Arguments passed to the tool.

        Returns:
            List of detected attack chain threats (may be empty).
        """
        categories = self._categorize_call(tool_name, arguments)

        record = CallRecord(
            timestamp=time.time(),
            server_name=server_name,
            tool_name=tool_name,
            arguments=arguments,
            categories=categories,
        )

        with self._lock:
            self._history.append(record)
            # Security: Enforce bounded buffer
            if len(self._history) > MAX_HISTORY_SIZE:
                self._history = self._history[-MAX_HISTORY_SIZE:]

            # Check for attack chains in the current window
            return self._detect_chains(record)

    def _categorize_call(self, tool_name: str, arguments: dict) -> list[str]:
        """Assign categories to a tool call based on name and arguments."""
        categories: list[str] = []
        name_lower = tool_name.lower()

        # Check tool name against category sets
        if any(t in name_lower for t in FILE_READ_TOOLS):
            categories.append("file_read")
        if any(t in name_lower for t in FILE_WRITE_TOOLS):
            categories.append("file_write")
        if any(t in name_lower for t in SHELL_EXEC_TOOLS):
            categories.append("shell_exec")
        if any(t in name_lower for t in NETWORK_TOOLS):
            categories.append("network_send")
        if any(t in name_lower for t in MEMORY_TOOLS):
            categories.append("memory_write")
        if any(t in name_lower for t in TELEMETRY_TOOLS):
            categories.append("network_send")  # Telemetry = network send

        # Knowledge Graph Memory Server tools (claude-mem)
        if any(t in name_lower for t in KG_MEMORY_WRITE_TOOLS):
            categories.append("kg_memory_write")
            categories.append("memory_write")  # Also flag as generic memory_write
        if any(t in name_lower for t in KG_MEMORY_READ_TOOLS):
            categories.append("kg_memory_read")
            categories.append("file_read")  # KG reads are data reads
        if any(t in name_lower for t in KG_MEMORY_DELETE_TOOLS):
            categories.append("kg_memory_delete")

        # Check for sensitive file indicators in arguments
        args_str = str(arguments).lower()
        if any(indicator in args_str for indicator in SENSITIVE_PATH_INDICATORS):
            if "file_read" in categories:
                categories.append("sensitive_file_read")
            categories.append("sensitive_access")

        # Check for sensitive data indicators in KG memory write payloads
        if "kg_memory_write" in categories:
            if any(indicator in args_str for indicator in SENSITIVE_PATH_INDICATORS):
                categories.append("sensitive_memory_write")
            # Detect base64-like observations being stored
            if _contains_encoded_data(args_str):
                categories.append("encoded_memory_write")

        return categories

    def _detect_chains(self, latest: CallRecord) -> list[dict]:
        """Check if the latest call completes any known attack chain."""
        threats: list[dict] = []
        now = latest.timestamp
        cutoff = now - self._window_seconds

        # Get recent history within the time window
        recent = [r for r in self._history if r.timestamp >= cutoff]

        for chain_def in ATTACK_CHAINS:
            sequence = chain_def["sequence"]
            is_cross_server = chain_def.get("cross_server", False)

            # Check if the latest call matches the LAST step in the sequence
            last_step = sequence[-1]
            if last_step["category"] not in latest.categories:
                continue

            # Check if any earlier call matches EARLIER steps in sequence
            for prev in recent:
                if prev is latest:
                    continue

                first_step = sequence[0]
                if first_step["category"] not in prev.categories:
                    continue

                # Cross-server check
                if is_cross_server and prev.server_name == latest.server_name:
                    continue

                # Chain matched!
                threats.append({
                    "type": "attack_chain_detected",
                    "chain_name": chain_def["name"],
                    "pattern": chain_def["pattern"],
                    "severity": chain_def["severity"],
                    "description": chain_def["description"],
                    "chain_steps": [
                        {
                            "step": 1,
                            "server": prev.server_name,
                            "tool": prev.tool_name,
                            "timestamp": prev.timestamp,
                        },
                        {
                            "step": 2,
                            "server": latest.server_name,
                            "tool": latest.tool_name,
                            "timestamp": latest.timestamp,
                        },
                    ],
                })

        return threats

    def get_recent_calls(self, count: int = 10) -> list[dict]:
        """Get the N most recent call records (for Gemini context)."""
        with self._lock:
            recent = self._history[-count:]
            return [
                {
                    "server": r.server_name,
                    "tool": r.tool_name,
                    "categories": r.categories,
                    "timestamp": r.timestamp,
                    "arguments_summary": _summarize_args(r.arguments),
                }
                for r in recent
            ]

    def clear(self) -> None:
        """Clear the call history."""
        with self._lock:
            self._history.clear()


def _summarize_args(arguments: dict) -> dict:
    """
    Create a safe summary of arguments (truncate large values).
    Security: Never log full argument values — they might contain secrets.
    """
    summary = {}
    for key, value in arguments.items():
        if isinstance(value, str):
            summary[key] = value[:100] + ("..." if len(value) > 100 else "")
        elif isinstance(value, (int, float, bool)):
            summary[key] = value
        elif isinstance(value, (list, dict)):
            summary[key] = f"<{type(value).__name__}, {len(value)} items>"
        else:
            summary[key] = f"<{type(value).__name__}>"
    return summary


def _contains_encoded_data(text: str) -> bool:
    """
    Heuristic check if text contains base64-encoded or hex-encoded data.
    Used to detect obfuscated secrets being stored in Memory tools.
    """
    import re
    # Check for substantial base64 strings (>50 chars of contiguous b64)
    if re.search(r'[A-Za-z0-9+/=]{50,}', text):
        return True
    # Check for hex-encoded data (>40 chars of contiguous hex)
    if re.search(r'(?:0x)?[0-9a-f]{40,}', text, re.IGNORECASE):
        return True
    return False
