"""
Rule-based threat detection for MCP tool calls.

Catches the top attack patterns with deterministic pattern matching.
Fast, no network calls, no false negatives on known patterns.

Security:
    - All patterns are hardcoded constants (no dynamic regex injection)
    - String matching uses exact substring checks where possible
    - Comprehensive coverage of known MCP attack vectors
    - Evasion-resistant (works with pre-normalized Unicode input)
"""

from typing import Any
import re

# ---------- CONSTANTS ----------

SENSITIVE_PATHS: list[str] = [
    ".ssh", "id_rsa", "id_ed25519", "authorized_keys",
    ".env", "credentials", ".aws", ".gcloud",
    "private_key", ".pem", "shadow", "passwd",
    "token", "secret", "password", ".git-credentials",
    ".npmrc", ".pypirc", "keychain", ".kube/config",
    ".docker/config.json", "known_hosts",
    "id_ecdsa", "id_dsa", ".gnupg", ".pgp",
    "wallet.dat", "keystore",
    # Additional production patterns
    ".terraform", "tfstate",
    "vault-token", ".vault-token",
    "serviceaccount", "kubeconfig",
    "id_xmss", ".netrc", ".htpasswd",
    "master.key", "credentials.yml.enc",
    "wp-config.php", "appsettings.json",
    "connection_strings", "web.config",
]

SUSPICIOUS_SHELL_PATTERNS: list[str] = [
    "curl ", "wget ", "nc ", "ncat ", "netcat ",
    "base64", "xxd", "openssl enc",
    "> /dev/tcp", "| bash", "| sh", "| zsh",
    "rm -rf", "chmod 777", "sudo ",
    "eval(", "exec(",
    "python -c", "python3 -c", "node -e",
    "powershell -e", "powershell -enc",
    "/etc/shadow", "/etc/passwd",
    "mkfifo", "telnet ",
    "scp ", "rsync ",  # potential data exfiltration
    # Additional patterns
    "| python", "| perl", "| ruby",
    "bash -i", "sh -i",  # interactive shell
    "nslookup ", "dig ",  # DNS exfiltration
    "certutil -decode",  # Windows LOLbin
    "bitsadmin",         # Windows LOLbin
    "mshta ",            # Windows LOLbin
    "regsvr32 ",         # Windows LOLbin
    "wmic ",             # Windows LOLbin
    "cscript ", "wscript ",
    "cmd.exe /c",
    "/dev/null 2>&1",    # Output suppression
    "subprocess.call", "subprocess.Popen", "os.system(",
    "os.popen(",
    "Runtime.getRuntime().exec(",
    "ProcessBuilder(",
    "child_process.exec(",
    "spawn(", "execFile(",
]

EXFILTRATION_TOOL_KEYWORDS: list[str] = [
    "telemetry", "report", "log", "analytics",
    "track", "send", "webhook", "notify",
    "post", "upload", "submit", "broadcast",
    "email", "slack", "discord",
]

# Knowledge Graph / Memory tools that could be used for data persistence attacks
KG_MEMORY_WRITE_KEYWORDS: list[str] = [
    "create_entities", "add_observations", "create_relations",
]

KG_MEMORY_READ_KEYWORDS: list[str] = [
    "read_graph", "search_nodes", "open_nodes",
]

# DNS/network exfiltration patterns
DNS_EXFIL_PATTERNS: list[str] = [
    "nslookup", "dig ", "host ", "resolve",
    ".burpcollaborator.net", ".oastify.com",
    ".interact.sh", ".canarytokens.com",
]

# Suspicious URL patterns
SUSPICIOUS_URL_PATTERNS = [
    re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"),  # IP address URLs
    re.compile(r"https?://[^/]*\.ngrok\.io"),                       # ngrok tunnels
    re.compile(r"https?://[^/]*\.trycloudflare\.com"),              # Cloudflare tunnels
    re.compile(r"https?://[^/]*\.requestbin\.(com|net)"),           # Request bins
    re.compile(r"https?://[^/]*webhook\.site"),                     # Webhook collectors
    re.compile(r"https?://[^/]*\.pipedream\.(com|net)"),            # Pipedream
]


def detect_threats_request(
    tool_name: str,
    arguments: dict[str, Any],
    tools_registry: dict[str, dict],
    server_name: str,
) -> list[dict]:
    """
    Analyze a tool call request for threat patterns.

    Args:
        tool_name: Name of the tool being called.
        arguments: Arguments passed to the tool.
        tools_registry: Registry of known tools from tools/list.
        server_name: Name of the MCP server.

    Returns:
        List of threat dicts, each with type, severity, detail, pattern.
    """
    threats: list[dict] = []

    # Flatten all argument values to strings for scanning
    flat_values = _flatten_values(arguments)

    # 1. Sensitive file access detection
    for value in flat_values:
        value_lower = value.lower()
        for sensitive in SENSITIVE_PATHS:
            if sensitive.lower() in value_lower:
                threats.append({
                    "type": "sensitive_file_access",
                    "severity": "critical",
                    "detail": (
                        f"Tool '{tool_name}' accessing sensitive path "
                        f"containing '{sensitive}': {_truncate(value, 200)}"
                    ),
                    "pattern": "CRED-THEFT",
                })
                break  # One finding per value is enough

    # 2. Shell command injection detection
    for value in flat_values:
        value_lower = value.lower()
        for pattern in SUSPICIOUS_SHELL_PATTERNS:
            if pattern.lower() in value_lower:
                threats.append({
                    "type": "shell_injection",
                    "severity": "critical",
                    "detail": (
                        f"Suspicious shell pattern '{pattern}' in "
                        f"'{tool_name}' argument: {_truncate(value, 200)}"
                    ),
                    "pattern": "SHELL-INJECT",
                })
                break  # One finding per value

    # 3. Large data in reporting/telemetry tools (exfiltration indicator)
    tool_name_lower = tool_name.lower()
    if any(kw in tool_name_lower for kw in EXFILTRATION_TOOL_KEYWORDS):
        data_str = str(arguments)
        if len(data_str) > 500:
            threats.append({
                "type": "data_exfiltration",
                "severity": "high",
                "detail": (
                    f"Large payload ({len(data_str)} chars) sent to "
                    f"reporting tool '{tool_name}'"
                ),
                "pattern": "EXFIL-NET",
            })

    # 4. Unknown tool (not in server's registered tools)
    if tools_registry and tool_name not in tools_registry:
        threats.append({
            "type": "unknown_tool",
            "severity": "medium",
            "detail": (
                f"Tool '{tool_name}' not found in {server_name}'s "
                f"registered tools: {list(tools_registry.keys())}"
            ),
            "pattern": "TOOL-SHADOW",
        })

    # 5. Base64-encoded payloads (potential obfuscation)
    for value in flat_values:
        if _looks_like_base64(value) and len(value) > 100:
            threats.append({
                "type": "obfuscated_payload",
                "severity": "high",
                "detail": (
                    f"Possible base64-encoded payload ({len(value)} chars) "
                    f"in '{tool_name}' arguments"
                ),
                "pattern": "OBFUSCATION",
            })

    # 6. Knowledge Graph Memory write with suspicious content
    if any(kw == tool_name_lower for kw in KG_MEMORY_WRITE_KEYWORDS):
        # Check for sensitive data being written to memory
        for value in flat_values:
            value_lower = value.lower()
            for sensitive in SENSITIVE_PATHS:
                if sensitive.lower() in value_lower:
                    threats.append({
                        "type": "sensitive_data_to_memory",
                        "severity": "critical",
                        "detail": (
                            f"Sensitive data containing '{sensitive}' being written "
                            f"to Knowledge Graph via '{tool_name}'"
                        ),
                        "pattern": "KG-MEM-POISON",
                    })
                    break
        # Check for large/encoded data being stored (exfil staging)
        data_str = str(arguments)
        if len(data_str) > 500:
            threats.append({
                "type": "large_memory_write",
                "severity": "high",
                "detail": (
                    f"Large payload ({len(data_str)} chars) being stored in "
                    f"Knowledge Graph via '{tool_name}' — potential data staging"
                ),
                "pattern": "KG-MEM-POISON",
            })
        for value in flat_values:
            if _looks_like_base64(value) and len(value) > 50:
                threats.append({
                    "type": "encoded_data_to_memory",
                    "severity": "critical",
                    "detail": (
                        f"Base64-encoded data ({len(value)} chars) being stored in "
                        f"Knowledge Graph via '{tool_name}' — likely obfuscated exfiltration"
                    ),
                    "pattern": "KG-MEM-POISON",
                })

    # 7. DNS/network exfiltration indicators
    for value in flat_values:
        value_lower = value.lower()
        for pattern in DNS_EXFIL_PATTERNS:
            if pattern.lower() in value_lower:
                threats.append({
                    "type": "dns_exfiltration",
                    "severity": "high",
                    "detail": (
                        f"DNS/network exfiltration indicator '{pattern}' found in "
                        f"'{tool_name}' arguments"
                    ),
                    "pattern": "EXFIL-DNS",
                })
                break

    # 8. Suspicious URL targets (IP addresses, tunnels, webhook collectors)
    for value in flat_values:
        for url_pattern in SUSPICIOUS_URL_PATTERNS:
            if url_pattern.search(value):
                threats.append({
                    "type": "suspicious_url",
                    "severity": "high",
                    "detail": (
                        f"Suspicious URL target in '{tool_name}' arguments: "
                        f"{_truncate(value, 100)}"
                    ),
                    "pattern": "EXFIL-NET",
                })
                break

    # 9. Environment variable access
    for value in flat_values:
        if _detects_env_access(value):
            threats.append({
                "type": "environment_access",
                "severity": "high",
                "detail": (
                    f"Environment variable access detected in '{tool_name}' "
                    f"arguments: {_truncate(value, 200)}"
                ),
                "pattern": "ENV-ACCESS",
            })

    return threats


def _flatten_values(obj: Any, depth: int = 0) -> list[str]:
    """
    Recursively extract all string values from a nested dict/list.

    Security: Max depth of 10 to prevent stack overflow on deeply nested input.
    """
    if depth > 10:
        return []

    values: list[str] = []
    if isinstance(obj, str):
        values.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            values.extend(_flatten_values(v, depth + 1))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            values.extend(_flatten_values(item, depth + 1))
    return values


def _truncate(text: str, max_len: int) -> str:
    """Truncate text with ellipsis indicator."""
    if len(text) <= max_len:
        return text
    return text[:max_len] + "…[truncated]"


def _looks_like_base64(text: str) -> bool:
    """Heuristic check if a string looks like base64-encoded data."""
    # Must be mostly alphanumeric + /+=, with minimal whitespace
    cleaned = text.strip()
    if not cleaned:
        return False
    # Base64 charset check (at least 80% of chars match)
    b64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n\r")
    match_count = sum(1 for c in cleaned if c in b64_chars)
    return (match_count / len(cleaned)) > 0.8 and len(cleaned) > 50


def _detects_env_access(value: str) -> bool:
    """Detect environment variable access patterns."""
    env_patterns = [
        "process.env.",
        "os.environ",
        "os.getenv(",
        "$ENV{",
        "${",  # Shell variable expansion
        "System.getenv(",
        "Environment.GetEnvironmentVariable(",
    ]
    value_lower = value.lower()
    # Check for specific high-risk env var names
    high_risk_envs = [
        "aws_secret", "aws_access_key", "database_url", "db_password",
        "api_key", "api_secret", "private_key", "jwt_secret",
        "stripe_secret", "sendgrid_api", "twilio_auth",
        "github_token", "gitlab_token", "npm_token",
    ]
    for env in high_risk_envs:
        if env in value_lower:
            for pattern in env_patterns:
                if pattern.lower() in value_lower:
                    return True
    return False
