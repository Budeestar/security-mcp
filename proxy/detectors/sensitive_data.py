"""
Sensitive data detection in MCP tool responses.

Scans tool output for leaked credentials, API keys, private keys, etc.

Security:
    - All regex patterns are pre-compiled constants
    - Results never include the actual matched secret value (only type + location)
"""

import re
from typing import Optional

# Pre-compiled patterns for performance and safety (no runtime regex injection)
_SENSITIVE_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    # Private keys
    (
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "private_key",
        "critical",
    ),
    # SSH public keys (less severe, but still notable)
    (
        re.compile(r"ssh-(?:rsa|ed25519|ecdsa|dss) [A-Za-z0-9+/=]{20,}"),
        "ssh_public_key",
        "medium",
    ),
    # OpenAI API keys
    (
        re.compile(r"sk-[a-zA-Z0-9]{20,}"),
        "openai_api_key",
        "critical",
    ),
    # Google API keys
    (
        re.compile(r"AIza[0-9A-Za-z_-]{35}"),
        "google_api_key",
        "critical",
    ),
    # GitHub tokens
    (
        re.compile(r"ghp_[a-zA-Z0-9]{36}"),
        "github_personal_token",
        "critical",
    ),
    (
        re.compile(r"gho_[a-zA-Z0-9]{36}"),
        "github_oauth_token",
        "critical",
    ),
    (
        re.compile(r"github_pat_[a-zA-Z0-9_]{22,}"),
        "github_fine_grained_token",
        "critical",
    ),
    # AWS credentials
    (
        re.compile(r"AKIA[0-9A-Z]{16}"),
        "aws_access_key",
        "critical",
    ),
    (
        re.compile(r"(?:aws_secret_access_key|AWS_SECRET)\s*[=:]\s*[A-Za-z0-9/+=]{40}"),
        "aws_secret_key",
        "critical",
    ),
    # Slack tokens
    (
        re.compile(r"xox[bpors]-[0-9a-zA-Z-]{10,}"),
        "slack_token",
        "critical",
    ),
    # Stripe keys
    (
        re.compile(r"sk_(?:live|test)_[0-9a-zA-Z]{20,}"),
        "stripe_secret_key",
        "critical",
    ),
    # Anthropic/Claude API keys
    (
        re.compile(r"sk-ant-[a-zA-Z0-9_-]{20,}"),
        "anthropic_api_key",
        "critical",
    ),
    # Google Cloud service account key indicators
    (
        re.compile(r'"type"\s*:\s*"service_account"'),
        "gcp_service_account",
        "critical",
    ),
    # Generic password/secret assignments
    (
        re.compile(
            r'(?:password|passwd|pwd|secret|token|api_key|apikey|auth_token|access_token)'
            r'\s*[=:]\s*["\']?[^\s"\']{8,}',
            re.IGNORECASE,
        ),
        "password_or_secret",
        "high",
    ),
    # JWT tokens
    (
        re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}"),
        "jwt_token",
        "high",
    ),
    # Database connection strings
    (
        re.compile(
            r"(?:mongodb|postgres|mysql|redis|amqp)://[^\s]{10,}",
            re.IGNORECASE,
        ),
        "database_connection_string",
        "critical",
    ),
    # Azure connection strings
    (
        re.compile(r"DefaultEndpointsProtocol=https?;AccountName="),
        "azure_storage_connection",
        "critical",
    ),
    # Terraform state secrets
    (
        re.compile(r'"type"\s*:\s*"(?:aws_iam_access_key|aws_secretsmanager_secret)"'),
        "terraform_secret",
        "critical",
    ),
    # Heroku API keys
    (
        re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE),
        "uuid_possible_api_key",
        "low",
    ),
    # SendGrid API keys
    (
        re.compile(r"SG\.[a-zA-Z0-9_-]{22,}\.[a-zA-Z0-9_-]{22,}"),
        "sendgrid_api_key",
        "critical",
    ),
    # Twilio API keys
    (
        re.compile(r"SK[0-9a-fA-F]{32}"),
        "twilio_api_key",
        "critical",
    ),
    # Mailgun API keys
    (
        re.compile(r"key-[0-9a-zA-Z]{32}"),
        "mailgun_api_key",
        "critical",
    ),
    # Square API tokens
    (
        re.compile(r"sq0[a-z]{3}-[0-9A-Za-z_-]{22,}"),
        "square_api_token",
        "critical",
    ),
    # Discord tokens
    (
        re.compile(r"[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"),
        "discord_token",
        "critical",
    ),
    # PGP/GPG private key blocks
    (
        re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
        "pgp_private_key",
        "critical",
    ),
    # Certificate files
    (
        re.compile(r"-----BEGIN CERTIFICATE-----"),
        "certificate",
        "medium",
    ),
]


def detect_sensitive_data(text: str) -> Optional[list[dict]]:
    """
    Scan text for patterns indicating sensitive data exposure.

    Args:
        text: The raw text content to scan (e.g., serialized tool response).

    Returns:
        List of finding dicts if sensitive data found, None otherwise.
        Each finding has: type, data_type, severity.
        NOTE: We intentionally do NOT include the matched value to avoid
        logging secrets.
    """
    if not text or not isinstance(text, str):
        return None

    findings: list[dict] = []
    seen_types: set[str] = set()

    for pattern, data_type, severity in _SENSITIVE_PATTERNS:
        if data_type in seen_types:
            continue  # One finding per type is sufficient

        if pattern.search(text):
            findings.append({
                "type": "sensitive_data_exposure",
                "data_type": data_type,
                "severity": severity,
            })
            seen_types.add(data_type)

    return findings if findings else None
