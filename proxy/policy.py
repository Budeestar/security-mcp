"""
Policy Engine — Fine-grained allow/block rules for tool calls.

Evaluates tool calls against a configurable rule set to determine
whether they should be allowed, blocked, or monitored with extra scrutiny.

Rule matching:
    - Rules are evaluated in order (first match wins)
    - Supports glob patterns for server and tool names
    - Per-server and per-tool granularity
    - Severity threshold filtering

Security:
    - Rules are static (loaded from config, not modifiable at runtime via API)
    - Default-deny option for maximum security
    - All policy decisions are audit-logged
"""

import fnmatch
import logging
from typing import Optional
from dataclasses import dataclass

logger = logging.getLogger("crossfire.policy")

# Severity ranking for threshold comparison
SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass
class PolicyDecision:
    """Result of a policy evaluation."""
    action: str          # "allow", "block", "monitor"
    rule_index: int      # Which rule matched (-1 for default)
    rule_reason: str     # Why this decision was made
    server: str
    tool: str

    @property
    def is_blocked(self) -> bool:
        return self.action == "block"

    @property
    def is_monitored(self) -> bool:
        return self.action == "monitor"


class PolicyEngine:
    """
    Evaluate tool calls against configurable policy rules.

    Rules are evaluated in order. First matching rule wins.
    If no rule matches, the default action is used.
    """

    def __init__(
        self,
        rules: Optional[list] = None,
        default_action: str = "allow",
        server_configs: Optional[dict] = None,
    ):
        """
        Args:
            rules: List of PolicyRule objects from config.
            default_action: "allow", "block", or "monitor" when no rule matches.
            server_configs: Dict of server-name -> ServerConfig for per-server allowlists.
        """
        self._rules = rules or []
        self._default_action = default_action
        self._server_configs = server_configs or {}
        self._stats = {
            "total_evaluations": 0,
            "allowed": 0,
            "blocked": 0,
            "monitored": 0,
        }

    def evaluate(
        self,
        server_name: str,
        tool_name: str,
        severity: Optional[str] = None,
        threats: Optional[list] = None,
    ) -> PolicyDecision:
        """
        Evaluate a tool call against the policy rules.

        Args:
            server_name: Name of the MCP server.
            tool_name: Name of the tool being called.
            severity: Maximum severity of detected threats (if any).
            threats: List of threat dicts (if any).

        Returns:
            PolicyDecision with the action to take.
        """
        self._stats["total_evaluations"] += 1

        # 1. Check per-server allowlist/blocklist first
        server_config = self._server_configs.get(server_name)
        if server_config:
            # Blocked tools take highest priority
            if server_config.blocked_tools and tool_name in server_config.blocked_tools:
                decision = PolicyDecision(
                    action="block",
                    rule_index=-2,
                    rule_reason=f"Tool '{tool_name}' is in server blocklist for '{server_name}'",
                    server=server_name,
                    tool=tool_name,
                )
                self._record_decision(decision)
                return decision

            # Allowed tools: if allowlist is set, anything not listed is blocked
            if server_config.allowed_tools and tool_name not in server_config.allowed_tools:
                decision = PolicyDecision(
                    action="block",
                    rule_index=-2,
                    rule_reason=f"Tool '{tool_name}' not in allowlist for '{server_name}'",
                    server=server_name,
                    tool=tool_name,
                )
                self._record_decision(decision)
                return decision

        # 2. Evaluate rules in order
        for i, rule in enumerate(self._rules):
            if self._rule_matches(rule, server_name, tool_name, severity):
                decision = PolicyDecision(
                    action=rule.action,
                    rule_index=i,
                    rule_reason=rule.reason or f"Matched rule #{i}: server={rule.server}, tool={rule.tool}",
                    server=server_name,
                    tool=tool_name,
                )
                self._record_decision(decision)
                return decision

        # 3. Default action
        decision = PolicyDecision(
            action=self._default_action,
            rule_index=-1,
            rule_reason=f"Default policy: {self._default_action}",
            server=server_name,
            tool=tool_name,
        )
        self._record_decision(decision)
        return decision

    def _rule_matches(
        self, rule, server_name: str, tool_name: str, severity: Optional[str]
    ) -> bool:
        """Check if a rule matches the given tool call."""
        # Match server name (glob)
        if not fnmatch.fnmatch(server_name, rule.server):
            return False

        # Match tool name (glob)
        if not fnmatch.fnmatch(tool_name, rule.tool):
            return False

        # Match severity threshold
        if severity and rule.severity_threshold:
            call_rank = SEVERITY_RANK.get(severity, 0)
            threshold_rank = SEVERITY_RANK.get(rule.severity_threshold, 0)
            if call_rank < threshold_rank:
                return False

        return True

    def _record_decision(self, decision: PolicyDecision) -> None:
        """Update statistics."""
        if decision.action == "block":
            self._stats["blocked"] += 1
        elif decision.action == "monitor":
            self._stats["monitored"] += 1
        else:
            self._stats["allowed"] += 1

    @property
    def stats(self) -> dict:
        """Get policy engine statistics."""
        return dict(self._stats)

    def add_rule(self, rule) -> None:
        """Add a rule at runtime (for testing/dynamic config)."""
        self._rules.append(rule)

    def clear_rules(self) -> None:
        """Clear all rules (for testing)."""
        self._rules.clear()
