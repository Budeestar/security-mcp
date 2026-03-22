"""
Crossfire CLI — Main entry point.

Usage:
    python -m proxy.main install [--dry-run]
    python -m proxy.main uninstall
    python -m proxy.main status
    python -m proxy.main proxy --server-name NAME -- COMMAND [ARGS...]
    python -m proxy.main dashboard
    python -m proxy.main init          # Generate default .crossfire.yaml
    python -m proxy.main version       # Show version info
    python -m proxy.main health        # Check proxy health
"""

import argparse
import asyncio
import logging
import sys
import os


def setup_logging(verbose: bool = False) -> None:
    """Configure logging for Crossfire."""
    level = logging.DEBUG if verbose else logging.INFO
    # Log to stderr so we don't interfere with MCP stdout protocol
    logging.basicConfig(
        level=level,
        format="[Crossfire %(levelname)s] %(message)s",
        stream=sys.stderr,
    )


def cmd_install(args: argparse.Namespace) -> None:
    """Install Crossfire proxy on all detected MCP configs."""
    from .installer import install_proxy
    install_proxy(dry_run=args.dry_run)


def cmd_uninstall(args: argparse.Namespace) -> None:
    """Uninstall Crossfire proxy, restoring original configs."""
    from .installer import uninstall_proxy
    uninstall_proxy()


def cmd_status(args: argparse.Namespace) -> None:
    """Show proxy status for all detected configs."""
    from .installer import show_status
    show_status()


def cmd_proxy(args: argparse.Namespace) -> None:
    """Run the proxy for a single MCP server."""
    from .proxy import CrossfireProxy
    from .config import load_config

    if not args.server_command:
        print("Error: No server command specified after --", file=sys.stderr)
        sys.exit(1)

    config = load_config(args.config)

    proxy = CrossfireProxy(
        server_command=args.server_command,
        server_name=args.server_name,
        mode=args.mode,
        enable_gemini=not args.no_gemini,
        config=config,
    )

    try:
        asyncio.run(proxy.run())
    except KeyboardInterrupt:
        pass


def cmd_dashboard(args: argparse.Namespace) -> None:
    """Start the dashboard server."""
    # Add the parent directory to sys.path so we can import dashboard_server
    parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if parent_dir not in sys.path:
        sys.path.insert(0, parent_dir)

    from dashboard_server.server import start_server
    start_server(
        host=args.host,
        port=args.port,
    )


def cmd_init(args: argparse.Namespace) -> None:
    """Generate a default .crossfire.yaml configuration file."""
    from .config import generate_default_config
    from pathlib import Path

    config_path = Path(".crossfire.yaml")
    if config_path.exists() and not args.force:
        print(f"⚠️  {config_path} already exists. Use --force to overwrite.")
        sys.exit(1)

    config_path.write_text(generate_default_config(), encoding="utf-8")
    print(f"✅ Generated {config_path}")
    print("   Edit this file to customize Crossfire's behavior.")
    print("   Key settings:")
    print("     mode: monitor|block")
    print("     dashboard.auth_token: Set a token for API auth")
    print("     hmac.secret: Set a secret for event signing")
    print("     audit.enabled: Enable persistent audit logs")
    print("     policy.rules: Add allow/block rules per server/tool")


def cmd_version(args: argparse.Namespace) -> None:
    """Show version information."""
    from . import __version__
    print(f"🔥 Crossfire MCP Security Proxy v{__version__}")
    print(f"   Python: {sys.version}")
    print(f"   Platform: {sys.platform}")

    # Check config
    try:
        from .config import load_config
        config = load_config()
        if config.config_path:
            print(f"   Config: {config.config_path}")
        else:
            print("   Config: defaults (no .crossfire.yaml found)")
        print(f"   Mode: {config.mode}")
        print(f"   HMAC: {'enabled' if config.hmac.enabled else 'disabled'}")
        print(f"   Audit: {'enabled' if config.audit.enabled else 'disabled'}")
        print(f"   Policy rules: {len(config.policy.rules)}")
    except Exception:
        print("   Config: unable to load")


def cmd_health(args: argparse.Namespace) -> None:
    """Check proxy and dashboard health."""
    import urllib.request
    import json

    url = f"http://{args.host}:{args.port}/api/health"
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            status = data.get("status", "unknown")
            icon = {"healthy": "✅", "degraded": "⚠️", "unhealthy": "❌"}.get(status, "❓")
            print(f"{icon} Dashboard: {status}")
            print(f"   Version: {data.get('version', 'unknown')}")
            print(f"   Events: {data.get('event_store_size', 'N/A')}")
            print(f"   Clients: {data.get('connected_clients', 'N/A')}")
            print(f"   Mode: {data.get('guardian_mode', 'N/A')}")
            if "proxy" in data:
                proxy = data["proxy"]
                print(f"   Proxy status: {proxy.get('status', 'unknown')}")
                if proxy.get("issues"):
                    for issue in proxy["issues"]:
                        print(f"   ⚠️  {issue}")
    except Exception as e:
        print(f"❌ Cannot reach dashboard at {url}: {e}")
        sys.exit(1)


def main() -> None:
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="crossfire",
        description="🔥 Crossfire — MCP Security Proxy v2.0",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose logging",
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # -- install --
    install_parser = subparsers.add_parser(
        "install",
        help="Install Crossfire proxy on all detected MCP configs",
    )
    install_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would change without modifying files",
    )
    install_parser.set_defaults(func=cmd_install)

    # -- uninstall --
    uninstall_parser = subparsers.add_parser(
        "uninstall",
        help="Restore original MCP configs",
    )
    uninstall_parser.set_defaults(func=cmd_uninstall)

    # -- status --
    status_parser = subparsers.add_parser(
        "status",
        help="Show proxy status for all detected configs",
    )
    status_parser.set_defaults(func=cmd_status)

    # -- proxy --
    proxy_parser = subparsers.add_parser(
        "proxy",
        help="Run the proxy for a single MCP server",
    )
    proxy_parser.add_argument(
        "--server-name",
        required=True,
        help="Name of the MCP server being proxied",
    )
    proxy_parser.add_argument(
        "--mode",
        choices=["monitor", "block"],
        default="monitor",
        help="Guardian mode: monitor (log only) or block (reject threats)",
    )
    proxy_parser.add_argument(
        "--no-gemini",
        action="store_true",
        help="Disable Gemini-powered analysis",
    )
    proxy_parser.add_argument(
        "--config",
        default=None,
        help="Path to .crossfire.yaml config file",
    )
    proxy_parser.add_argument(
        "server_command",
        nargs=argparse.REMAINDER,
        help="Server command (after --)",
    )
    proxy_parser.set_defaults(func=cmd_proxy)

    # -- dashboard --
    dashboard_parser = subparsers.add_parser(
        "dashboard",
        help="Start the Crossfire monitoring dashboard",
    )
    dashboard_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Dashboard host (default: 127.0.0.1)",
    )
    dashboard_parser.add_argument(
        "--port",
        type=int,
        default=9099,
        help="Dashboard port (default: 9099)",
    )
    dashboard_parser.set_defaults(func=cmd_dashboard)

    # -- init --
    init_parser = subparsers.add_parser(
        "init",
        help="Generate a default .crossfire.yaml configuration file",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing config file",
    )
    init_parser.set_defaults(func=cmd_init)

    # -- version --
    version_parser = subparsers.add_parser(
        "version",
        help="Show version and configuration info",
    )
    version_parser.set_defaults(func=cmd_version)

    # -- health --
    health_parser = subparsers.add_parser(
        "health",
        help="Check dashboard and proxy health",
    )
    health_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Dashboard host (default: 127.0.0.1)",
    )
    health_parser.add_argument(
        "--port",
        type=int,
        default=9099,
        help="Dashboard port (default: 9099)",
    )
    health_parser.set_defaults(func=cmd_health)

    args = parser.parse_args()
    setup_logging(args.verbose)

    if not args.command:
        parser.print_help()
        sys.exit(1)

    # Strip leading '--' from server_command if present
    if args.command == "proxy" and args.server_command:
        if args.server_command and args.server_command[0] == "--":
            args.server_command = args.server_command[1:]

    args.func(args)


if __name__ == "__main__":
    main()
