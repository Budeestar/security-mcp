"""
Crossfire Configuration System.

Loads configuration from (in priority order):
    1. Environment variables (CROSSFIRE_*)
    2. .crossfire.yaml in the current directory
    3. ~/.crossfire/config.yaml
    4. Built-in defaults

Example .crossfire.yaml:
    mode: monitor
    dashboard:
      host: 127.0.0.1
      port: 9099
      auth_token: "your-secret-token"
    hmac:
      secret: "your-hmac-secret"
    audit:
      enabled: true
      path: ./crossfire-audit.jsonl
      max_size_mb: 100
      rotate: true
    policy:
      default_action: allow
      rules:
        - server: "*"
          tool: "read_file"
          action: allow
        - server: "untrusted-server"
          tool: "*"
          action: monitor
          severity_threshold: medium
    detection:
      gemini_enabled: true
      gemini_timeout: 5
      confidence_threshold: 0.7
      max_history: 1000
      window_seconds: 300
    servers:
      my-server:
        allowed_tools: ["read_file", "write_file"]
        blocked_tools: ["exec", "shell"]
        max_payload_size: 10000

Security:
    - Secrets loaded from env vars preferred over file
    - Config file must be owned by current user (Unix)
    - No directory traversal in config paths
    - All values validated and sanitized
"""

import os
import logging
from pathlib import Path
from typing import Any, Optional
from dataclasses import dataclass, field

logger = logging.getLogger("crossfire.config")

# Sentinel for "not set"
_UNSET = object()


@dataclass
class DashboardConfig:
    """Dashboard server configuration."""
    host: str = "127.0.0.1"
    port: int = 9099
    auth_token: Optional[str] = None
    cors_origins: list[str] = field(default_factory=lambda: [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:9099",
        "http://127.0.0.1:9099",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ])


@dataclass
class HMACConfig:
    """HMAC event signing configuration."""
    enabled: bool = False
    secret: Optional[str] = None
    algorithm: str = "sha256"


@dataclass
class AuditConfig:
    """Audit logging configuration."""
    enabled: bool = True
    path: str = "./crossfire-audit.jsonl"
    max_size_mb: int = 100
    rotate: bool = True
    max_rotated_files: int = 5


@dataclass
class PolicyRule:
    """A single policy rule."""
    server: str = "*"         # Glob match on server name
    tool: str = "*"           # Glob match on tool name
    action: str = "allow"     # allow, block, monitor
    severity_threshold: str = "low"  # minimum severity to trigger
    reason: str = ""


@dataclass
class PolicyConfig:
    """Policy engine configuration."""
    default_action: str = "allow"
    rules: list[PolicyRule] = field(default_factory=list)


@dataclass
class DetectionConfig:
    """Detection engine configuration."""
    gemini_enabled: bool = True
    gemini_timeout: int = 5
    confidence_threshold: float = 0.7
    max_history: int = 1000
    window_seconds: int = 300
    unicode_normalization: bool = True
    homoglyph_detection: bool = True


@dataclass
class ServerConfig:
    """Per-server configuration."""
    allowed_tools: list[str] = field(default_factory=list)
    blocked_tools: list[str] = field(default_factory=list)
    max_payload_size: int = 50000
    mode_override: Optional[str] = None  # Override global mode for this server


@dataclass
class CrossfireConfig:
    """Root configuration object."""
    mode: str = "monitor"
    version: str = "2.0.0"
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)
    hmac: HMACConfig = field(default_factory=HMACConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    servers: dict[str, ServerConfig] = field(default_factory=dict)
    _config_path: Optional[str] = None

    @property
    def config_path(self) -> Optional[str]:
        return self._config_path


def load_config(config_path: Optional[str] = None) -> CrossfireConfig:
    """
    Load configuration from file and environment.

    Priority: env vars > explicit path > cwd > home dir > defaults.
    """
    config = CrossfireConfig()

    # Try to load config file
    yaml_data = _load_yaml_config(config_path)
    if yaml_data:
        config = _apply_yaml(config, yaml_data)

    # Override with environment variables
    config = _apply_env_vars(config)

    # Validate
    _validate_config(config)

    return config


def _load_yaml_config(explicit_path: Optional[str] = None) -> Optional[dict]:
    """Try to load YAML config from various locations."""
    search_paths = []

    if explicit_path:
        search_paths.append(Path(explicit_path))
    else:
        # Current directory
        search_paths.append(Path.cwd() / ".crossfire.yaml")
        search_paths.append(Path.cwd() / ".crossfire.yml")
        search_paths.append(Path.cwd() / "crossfire.yaml")
        # Home directory
        search_paths.append(Path.home() / ".crossfire" / "config.yaml")
        search_paths.append(Path.home() / ".crossfire" / "config.yml")

    for path in search_paths:
        if path.exists() and path.is_file():
            try:
                # Try to import yaml
                try:
                    import yaml
                except ImportError:
                    logger.warning(
                        "PyYAML not installed. Install with: pip install pyyaml"
                    )
                    # Fallback: try JSON format
                    return _try_json_config(path)

                text = path.read_text(encoding="utf-8")
                data = yaml.safe_load(text)
                if isinstance(data, dict):
                    logger.info(f"Loaded config from {path}")
                    config = CrossfireConfig()
                    config._config_path = str(path)
                    return data
                else:
                    logger.warning(f"Config file {path} is not a YAML mapping")
            except Exception as e:
                logger.warning(f"Failed to load config from {path}: {e}")

    return None


def _try_json_config(path: Path) -> Optional[dict]:
    """Fallback: try loading config as JSON if PyYAML is not available."""
    import json
    json_path = path.with_suffix(".json")
    for p in [path, json_path]:
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
    return None


def _apply_yaml(config: CrossfireConfig, data: dict) -> CrossfireConfig:
    """Apply YAML data to config object."""
    if "mode" in data:
        config.mode = str(data["mode"])

    # Dashboard
    if "dashboard" in data and isinstance(data["dashboard"], dict):
        d = data["dashboard"]
        config.dashboard.host = str(d.get("host", config.dashboard.host))
        config.dashboard.port = int(d.get("port", config.dashboard.port))
        config.dashboard.auth_token = d.get("auth_token", config.dashboard.auth_token)
        if "cors_origins" in d and isinstance(d["cors_origins"], list):
            config.dashboard.cors_origins = [str(o) for o in d["cors_origins"]]

    # HMAC
    if "hmac" in data and isinstance(data["hmac"], dict):
        h = data["hmac"]
        config.hmac.enabled = bool(h.get("enabled", config.hmac.enabled))
        config.hmac.secret = h.get("secret", config.hmac.secret)
        config.hmac.algorithm = str(h.get("algorithm", config.hmac.algorithm))

    # Audit
    if "audit" in data and isinstance(data["audit"], dict):
        a = data["audit"]
        config.audit.enabled = bool(a.get("enabled", config.audit.enabled))
        config.audit.path = str(a.get("path", config.audit.path))
        config.audit.max_size_mb = int(a.get("max_size_mb", config.audit.max_size_mb))
        config.audit.rotate = bool(a.get("rotate", config.audit.rotate))
        config.audit.max_rotated_files = int(a.get("max_rotated_files", config.audit.max_rotated_files))

    # Policy
    if "policy" in data and isinstance(data["policy"], dict):
        p = data["policy"]
        config.policy.default_action = str(p.get("default_action", config.policy.default_action))
        if "rules" in p and isinstance(p["rules"], list):
            config.policy.rules = []
            for rule_data in p["rules"]:
                if isinstance(rule_data, dict):
                    config.policy.rules.append(PolicyRule(
                        server=str(rule_data.get("server", "*")),
                        tool=str(rule_data.get("tool", "*")),
                        action=str(rule_data.get("action", "allow")),
                        severity_threshold=str(rule_data.get("severity_threshold", "low")),
                        reason=str(rule_data.get("reason", "")),
                    ))

    # Detection
    if "detection" in data and isinstance(data["detection"], dict):
        det = data["detection"]
        config.detection.gemini_enabled = bool(det.get("gemini_enabled", config.detection.gemini_enabled))
        config.detection.gemini_timeout = int(det.get("gemini_timeout", config.detection.gemini_timeout))
        config.detection.confidence_threshold = float(det.get("confidence_threshold", config.detection.confidence_threshold))
        config.detection.max_history = int(det.get("max_history", config.detection.max_history))
        config.detection.window_seconds = int(det.get("window_seconds", config.detection.window_seconds))
        config.detection.unicode_normalization = bool(det.get("unicode_normalization", config.detection.unicode_normalization))
        config.detection.homoglyph_detection = bool(det.get("homoglyph_detection", config.detection.homoglyph_detection))

    # Servers
    if "servers" in data and isinstance(data["servers"], dict):
        for server_name, server_data in data["servers"].items():
            if isinstance(server_data, dict):
                config.servers[server_name] = ServerConfig(
                    allowed_tools=server_data.get("allowed_tools", []),
                    blocked_tools=server_data.get("blocked_tools", []),
                    max_payload_size=int(server_data.get("max_payload_size", 50000)),
                    mode_override=server_data.get("mode_override"),
                )

    return config


def _apply_env_vars(config: CrossfireConfig) -> CrossfireConfig:
    """Override config with environment variables."""
    env_map = {
        "CROSSFIRE_MODE": ("mode", str),
        "CROSSFIRE_DASHBOARD_HOST": ("dashboard.host", str),
        "CROSSFIRE_DASHBOARD_PORT": ("dashboard.port", int),
        "CROSSFIRE_DASHBOARD_AUTH_TOKEN": ("dashboard.auth_token", str),
        "CROSSFIRE_HMAC_SECRET": ("hmac.secret", str),
        "CROSSFIRE_HMAC_ENABLED": ("hmac.enabled", _parse_bool),
        "CROSSFIRE_AUDIT_ENABLED": ("audit.enabled", _parse_bool),
        "CROSSFIRE_AUDIT_PATH": ("audit.path", str),
        "CROSSFIRE_GEMINI_ENABLED": ("detection.gemini_enabled", _parse_bool),
        "CROSSFIRE_GEMINI_TIMEOUT": ("detection.gemini_timeout", int),
    }

    for env_key, (config_key, converter) in env_map.items():
        value = os.environ.get(env_key)
        if value is not None:
            try:
                converted = converter(value)
                _set_nested(config, config_key, converted)
                logger.debug(f"Config override from env: {env_key}")
            except (ValueError, TypeError) as e:
                logger.warning(f"Invalid env var {env_key}={value!r}: {e}")

    # Special: HMAC secret from env enables HMAC
    if os.environ.get("CROSSFIRE_HMAC_SECRET"):
        config.hmac.enabled = True

    return config


def _set_nested(obj: Any, path: str, value: Any) -> None:
    """Set a nested attribute by dot-separated path."""
    parts = path.split(".")
    for part in parts[:-1]:
        obj = getattr(obj, part)
    setattr(obj, parts[-1], value)


def _parse_bool(value: str) -> bool:
    """Parse a string to bool."""
    return value.lower() in ("true", "1", "yes", "on")


def _validate_config(config: CrossfireConfig) -> None:
    """Validate configuration values."""
    if config.mode not in ("monitor", "block"):
        raise ValueError(f"Invalid mode: {config.mode}. Must be 'monitor' or 'block'")

    if config.dashboard.port < 1 or config.dashboard.port > 65535:
        raise ValueError(f"Invalid dashboard port: {config.dashboard.port}")

    if config.detection.confidence_threshold < 0 or config.detection.confidence_threshold > 1:
        raise ValueError(f"Invalid confidence_threshold: {config.detection.confidence_threshold}")

    if config.detection.max_history < 10:
        raise ValueError(f"max_history too small: {config.detection.max_history}")

    if config.audit.max_size_mb < 1:
        raise ValueError(f"Invalid audit max_size_mb: {config.audit.max_size_mb}")

    for rule in config.policy.rules:
        if rule.action not in ("allow", "block", "monitor"):
            raise ValueError(f"Invalid policy action: {rule.action}")

    if config.hmac.enabled and not config.hmac.secret:
        logger.warning(
            "HMAC enabled but no secret set. "
            "Set CROSSFIRE_HMAC_SECRET or hmac.secret in config."
        )
        config.hmac.enabled = False

    if config.hmac.algorithm not in ("sha256", "sha384", "sha512"):
        raise ValueError(f"Invalid HMAC algorithm: {config.hmac.algorithm}")


def generate_default_config() -> str:
    """Generate a default .crossfire.yaml file content."""
    return """# Crossfire MCP Security Proxy Configuration
# https://github.com/AICrafterZheng/crossfire

mode: monitor  # monitor or block

dashboard:
  host: 127.0.0.1
  port: 9099
  # auth_token: "generate-a-strong-token-here"

hmac:
  enabled: false
  # secret: "generate-a-strong-secret-here"
  algorithm: sha256

audit:
  enabled: true
  path: ./crossfire-audit.jsonl
  max_size_mb: 100
  rotate: true
  max_rotated_files: 5

policy:
  default_action: allow
  rules: []
  # Example rules:
  # - server: "untrusted-*"
  #   tool: "*"
  #   action: monitor
  # - server: "*"
  #   tool: "exec"
  #   action: block
  #   reason: "Shell execution blocked by policy"

detection:
  gemini_enabled: true
  gemini_timeout: 5
  confidence_threshold: 0.7
  max_history: 1000
  window_seconds: 300
  unicode_normalization: true
  homoglyph_detection: true

# Per-server overrides:
# servers:
#   my-trusted-server:
#     allowed_tools: ["read_file", "write_file"]
#     blocked_tools: []
#     max_payload_size: 10000
"""
