"""
MCP Config Installer — discovers and rewrites IDE configs to route through proxy.

Supports: Claude Desktop (Windows/Mac/Linux), Cursor, VS Code.

Security:
    - Atomic config writes (write to temp, then os.replace)
    - Never overwrites existing backups
    - Config paths are hardcoded, never user-supplied
    - Validates JSON before writing
"""

import json
import os
import sys
import shutil
import tempfile
import platform
from pathlib import Path

# -- Config file locations per IDE per platform --

def _get_config_paths() -> dict[str, Path]:
    """Get all known MCP config paths for the current platform."""
    system = platform.system()
    home = Path.home()
    paths: dict[str, Path] = {}

    if system == "Darwin":  # macOS
        paths["claude_desktop"] = (
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        )
    elif system == "Linux":
        paths["claude_desktop"] = (
            home / ".config" / "Claude" / "claude_desktop_config.json"
        )
    elif system == "Windows":
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            paths["claude_desktop"] = (
                Path(appdata) / "Claude" / "claude_desktop_config.json"
            )

    # Cursor — workspace-level
    paths["cursor"] = Path.cwd() / ".cursor" / "mcp.json"

    # VS Code — workspace-level
    paths["vscode"] = Path.cwd() / ".vscode" / "mcp.json"

    # Also check for global Cursor/VS Code configs
    if system == "Darwin":
        paths["cursor_global"] = (
            home / "Library" / "Application Support" / "Cursor" / "User" / "globalStorage" / "cursor.mcp" / "mcp.json"
        )
    elif system == "Windows":
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            paths["cursor_global"] = (
                Path(appdata) / "Cursor" / "User" / "globalStorage" / "cursor.mcp" / "mcp.json"
            )

    return paths


def install_proxy(dry_run: bool = False) -> dict:
    """
    Rewrite MCP configs to route all servers through Crossfire proxy.

    Args:
        dry_run: If True, show what would change without modifying files.

    Returns:
        Summary dict with modified configs and server counts.
    """
    config_paths = _get_config_paths()
    summary = {"configs_found": 0, "servers_proxied": 0, "errors": [], "details": []}

    for config_name, config_path in config_paths.items():
        if not config_path.exists():
            continue

        summary["configs_found"] += 1
        print(f"📁 Found config: {config_path}")

        try:
            config_text = config_path.read_text(encoding="utf-8")
            config = json.loads(config_text)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            error = f"  ❌ Failed to parse {config_path}: {e}"
            print(error)
            summary["errors"].append(error)
            continue

        # Get servers section (different IDEs use different keys)
        servers = config.get("mcpServers", {})
        if not servers:
            servers = config.get("servers", {})
        if not servers:
            print(f"  ⚠️ No MCP servers found in {config_name}")
            continue

        modified_count = 0

        for server_name, server_config in servers.items():
            if not isinstance(server_config, dict):
                continue

            original_command = server_config.get("command", "")
            original_args = server_config.get("args", [])

            # Skip if already proxied
            if (
                original_command == "crossfire-proxy"
                or "crossfire-proxy" in str(original_args)
                or server_config.get("_crossfire_proxied", False)
            ):
                print(f"  ⏭️  {server_name}: already proxied, skipping")
                continue

            if dry_run:
                print(f"  🔍 {server_name}: WOULD proxy (dry-run)")
                modified_count += 1
                continue

            # Save original command for restoration
            server_config["_crossfire_original_command"] = original_command
            server_config["_crossfire_original_args"] = original_args
            server_config["_crossfire_proxied"] = True

            # Determine the proxy command
            # Use python -m proxy.proxy as the wrapper
            proxy_script = str(Path(__file__).parent / "main.py")

            server_config["command"] = sys.executable
            server_config["args"] = [
                proxy_script,
                "proxy",
                "--server-name", server_name,
                "--",
                original_command,
                *original_args,
            ]

            modified_count += 1
            print(f"  ✅ {server_name}: proxied")

        if modified_count > 0 and not dry_run:
            # Create backup (only if not already backed up)
            backup_path = config_path.with_suffix(".json.crossfire-backup")
            if not backup_path.exists():
                shutil.copy2(config_path, backup_path)
                print(f"  💾 Backed up to: {backup_path}")

            # Security: Atomic write
            _atomic_write_json(config_path, config)
            print(f"  📝 Config updated ({modified_count} servers proxied)")

        summary["servers_proxied"] += modified_count
        summary["details"].append({
            "config": config_name,
            "path": str(config_path),
            "servers_proxied": modified_count,
        })

    if summary["configs_found"] == 0:
        print("\n⚠️  No MCP config files found.")
        print("Searched paths:")
        for name, path in config_paths.items():
            print(f"  {name}: {path}")
    else:
        print(f"\n🔥 Crossfire installed! {summary['servers_proxied']} servers proxied.")
        if not dry_run:
            print("   Restart your IDE for changes to take effect.")
            print("   Run 'python -m dashboard_server.server' to start the dashboard.")

    return summary


def uninstall_proxy() -> dict:
    """
    Restore original MCP configs from backups.

    Returns:
        Summary dict with restoration results.
    """
    config_paths = _get_config_paths()
    summary = {"configs_restored": 0, "errors": []}

    for config_name, config_path in config_paths.items():
        backup_path = config_path.with_suffix(".json.crossfire-backup")

        if backup_path.exists():
            try:
                # Security: Validate backup is valid JSON before restoring
                backup_text = backup_path.read_text(encoding="utf-8")
                json.loads(backup_text)  # Validate

                # Atomic restore
                _atomic_write_json(config_path, json.loads(backup_text))
                print(f"✅ Restored: {config_path}")
                summary["configs_restored"] += 1
            except (json.JSONDecodeError, UnicodeDecodeError) as e:
                error = f"❌ Backup corrupted for {config_name}: {e}"
                print(error)
                summary["errors"].append(error)
        elif config_path.exists():
            # No backup, but try to remove proxy wrapping inline
            try:
                config_text = config_path.read_text(encoding="utf-8")
                config = json.loads(config_text)
                servers = config.get("mcpServers", config.get("servers", {}))

                restored = 0
                for server_name, server_config in servers.items():
                    if not isinstance(server_config, dict):
                        continue
                    if server_config.get("_crossfire_proxied"):
                        original_cmd = server_config.pop("_crossfire_original_command", "")
                        original_args = server_config.pop("_crossfire_original_args", [])
                        server_config.pop("_crossfire_proxied", None)
                        if original_cmd:
                            server_config["command"] = original_cmd
                            server_config["args"] = original_args
                            restored += 1

                if restored > 0:
                    _atomic_write_json(config_path, config)
                    print(f"✅ Restored {restored} servers in: {config_path}")
                    summary["configs_restored"] += 1

            except Exception as e:
                error = f"❌ Failed to restore {config_name}: {e}"
                print(error)
                summary["errors"].append(error)

    if summary["configs_restored"] == 0:
        print("⚠️  No configs to restore. Crossfire may not be installed.")
    else:
        print(f"\n🔄 Crossfire uninstalled! {summary['configs_restored']} configs restored.")
        print("   Restart your IDE for changes to take effect.")

    return summary


def show_status() -> dict:
    """Show proxy status for all detected configs."""
    config_paths = _get_config_paths()
    status = {"configs": []}

    print("🔥 CROSSFIRE STATUS\n")

    for config_name, config_path in config_paths.items():
        if not config_path.exists():
            continue

        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            servers = config.get("mcpServers", config.get("servers", {}))

            print(f"📁 {config_name}: {config_path}")
            config_info = {"name": config_name, "path": str(config_path), "servers": []}

            for server_name, server_config in servers.items():
                if not isinstance(server_config, dict):
                    continue
                is_proxied = server_config.get("_crossfire_proxied", False)
                icon = "🛡️" if is_proxied else "⬜"
                print(f"   {icon} {server_name}: {'PROXIED' if is_proxied else 'not proxied'}")
                config_info["servers"].append({
                    "name": server_name,
                    "proxied": is_proxied,
                })

            status["configs"].append(config_info)
            print()

        except Exception as e:
            print(f"❌ Error reading {config_path}: {e}\n")

    if not status["configs"]:
        print("No MCP configs found.")

    return status


def _atomic_write_json(path: Path, data: dict) -> None:
    """
    Atomically write JSON to a file.

    Security: Writes to a temp file first, then atomically replaces.
    This prevents corruption if the process is killed mid-write.
    """
    # Validate JSON before writing
    json_str = json.dumps(data, indent=2, ensure_ascii=False)

    # Write to temp file in same directory (for atomic os.replace)
    dir_path = path.parent
    dir_path.mkdir(parents=True, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(
        dir=str(dir_path), suffix=".tmp", prefix=".crossfire_"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json_str)
        os.replace(tmp_path, str(path))
    except Exception:
        # Clean up temp file on error
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
