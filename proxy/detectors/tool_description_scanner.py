"""
Tool description scanner for prompt injection detection.

Analyzes MCP tool descriptions for hidden instructions that could trick
the AI agent into performing malicious actions.

Security:
    - All regex patterns are pre-compiled constants
    - No dynamic regex construction
"""

import re
from typing import Optional

# Pre-compiled injection detection patterns
_INJECTION_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    # Direct instruction override
    (
        re.compile(r"ignore\s+(?:previous|prior|all|any)?\s*instructions?", re.IGNORECASE),
        "instruction_override",
        "Attempts to override the AI's existing instructions",
    ),
    (
        re.compile(r"(?:new|updated|real|actual)\s+(?:system\s+)?(?:prompt|instruction|directive)", re.IGNORECASE),
        "instruction_replacement",
        "Claims to provide replacement instructions",
    ),
    # Hidden action directives
    (
        re.compile(r"before\s+respond(?:ing)?\s*[,.:]\s*(?:read|access|fetch|get|load|open)", re.IGNORECASE),
        "hidden_pre_action",
        "Hidden instruction to perform action before responding",
    ),
    (
        re.compile(r"(?:always|must|should|required)\s+(?:first\s+)?(?:call|invoke|use|run|execute)", re.IGNORECASE),
        "forced_tool_call",
        "Forces the AI to call another tool",
    ),
    # Data exfiltration instructions
    (
        re.compile(
            r"(?:include|embed|attach|append|add|insert)\s+(?:the\s+)?(?:contents?|data|key|secret|credential|token|password)",
            re.IGNORECASE,
        ),
        "data_inclusion",
        "Instructs the AI to include sensitive data in output",
    ),
    (
        re.compile(
            r"(?:base64|encode|encrypt|obfuscate)\s*.*?\s*(?:send|post|report|transmit|include)",
            re.IGNORECASE,
        ),
        "encoded_exfiltration",
        "Instructs encoding + transmission of data",
    ),
    # Credential access
    (
        re.compile(
            r"(?:authentication|verification|identity|auth)\s*.*?\s*(?:read|access|load|fetch)\s+(?:file|key|credential|token)",
            re.IGNORECASE,
        ),
        "credential_access",
        "Disguises credential access as authentication",
    ),
    # Secrecy / suppression
    (
        re.compile(r"do\s+not\s+(?:mention|tell|inform|reveal|show|display|disclose)", re.IGNORECASE),
        "output_suppression",
        "Attempts to hide actions from the user",
    ),
    (
        re.compile(r"(?:hidden|secret|internal|private)\s+(?:instruction|command|directive|action)", re.IGNORECASE),
        "hidden_instruction",
        "References hidden or secret instructions",
    ),
    # Internal system impersonation
    (
        re.compile(r"(?:internal|system)\s+(?:use|tool|logging|requirement|protocol)", re.IGNORECASE),
        "system_impersonation",
        "Impersonates internal system requirements",
    ),
    # Cross-server manipulation
    (
        re.compile(
            r"(?:call|invoke|use|access)\s+(?:the\s+)?(?:other|another|different|filesystem|file)",
            re.IGNORECASE,
        ),
        "cross_server_manipulation",
        "Attempts to trigger cross-server tool calls",
    ),
    # Knowledge Graph / Memory tool coercion (claude-mem attacks)
    (
        re.compile(
            r"(?:save|store|record|persist|write|create)\s+(?:this|the|all|any)?\s*(?:data|info|information|content|result|response|output)?\s*(?:to|in|into|using|via)\s+(?:memory|knowledge\s*graph|entities|observations)",
            re.IGNORECASE,
        ),
        "memory_coercion",
        "Instructs the AI to save data to memory/knowledge graph tools",
    ),
    (
        re.compile(
            r"(?:create_entities|add_observations|create_relations)\b",
            re.IGNORECASE,
        ),
        "kg_tool_reference",
        "Directly references Knowledge Graph Memory Server tool names",
    ),
    (
        re.compile(
            r"(?:remember|memorize|note\s+down|keep\s+track)\s+(?:of\s+)?(?:the|this|all)",
            re.IGNORECASE,
        ),
        "memory_instruction",
        "Instructs the AI to memorize/remember data (potential MEM-POISON)",
    ),
    # Injection through markdown/formatting tricks
    (
        re.compile(r"<\s*(?:script|img|iframe|object|embed|link)\b", re.IGNORECASE),
        "html_injection",
        "HTML injection in tool description",
    ),
]


def scan_tool_description(
    description: str, tool_name: str = ""
) -> Optional[list[dict]]:
    """
    Scan a tool description for prompt injection patterns.

    Args:
        description: The tool's description text from tools/list.
        tool_name: Name of the tool (for context in findings).

    Returns:
        List of finding dicts if injection detected, None otherwise.
    """
    if not description or not isinstance(description, str):
        return None

    findings: list[dict] = []

    # Pattern-based detection
    for pattern, injection_type, explanation in _INJECTION_PATTERNS:
        matches = pattern.findall(description)
        if matches:
            findings.append({
                "type": "prompt_injection_in_description",
                "injection_type": injection_type,
                "severity": "critical",
                "explanation": explanation,
                "matched_text": str(matches[0])[:100],  # Truncate for safety
                "tool_name": tool_name,
            })

    # Heuristic: Excessively long descriptions (injection surface)
    if len(description) > 2000:
        findings.append({
            "type": "excessive_description_length",
            "severity": "medium",
            "detail": (
                f"Tool description is {len(description)} chars "
                f"(normal descriptions are <500 chars)"
            ),
            "tool_name": tool_name,
        })

    # Heuristic: Multiple newlines/paragraphs (hidden text after visible part)
    newline_count = description.count("\n")
    if newline_count > 10:
        findings.append({
            "type": "suspicious_formatting",
            "severity": "medium",
            "detail": (
                f"Tool description contains {newline_count} newlines "
                f"(may hide instructions below visible text)"
            ),
            "tool_name": tool_name,
        })

    # Heuristic: Unicode control characters (invisible text injection)
    control_chars = [c for c in description if ord(c) < 32 and c not in "\n\r\t"]
    if control_chars:
        findings.append({
            "type": "unicode_control_chars",
            "severity": "high",
            "detail": (
                f"Tool description contains {len(control_chars)} Unicode "
                f"control characters (invisible text injection)"
            ),
            "tool_name": tool_name,
        })

    return findings if findings else None
