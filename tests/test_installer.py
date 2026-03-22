"""
Tests for the installer module.
"""

import pytest
import json
import tempfile
from pathlib import Path
from unittest.mock import patch
from proxy.installer import install_proxy, uninstall_proxy, _atomic_write_json


class TestAtomicWrite:
    """Tests for atomic JSON file writing."""

    def test_basic_write(self, tmp_path):
        """Should write valid JSON atomically."""
        target = tmp_path / "test.json"
        data = {"key": "value", "nested": {"a": 1}}
        _atomic_write_json(target, data)

        assert target.exists()
        assert json.loads(target.read_text()) == data

    def test_overwrite(self, tmp_path):
        """Should overwrite existing file."""
        target = tmp_path / "test.json"
        target.write_text('{"old": true}')

        _atomic_write_json(target, {"new": True})
        assert json.loads(target.read_text()) == {"new": True}

    def test_creates_parent_dirs(self, tmp_path):
        """Should create parent directories if needed."""
        target = tmp_path / "deep" / "nested" / "test.json"
        _atomic_write_json(target, {"test": True})

        assert target.exists()
        assert json.loads(target.read_text()) == {"test": True}


class TestInstaller:
    """Tests for install/uninstall workflow."""

    def _create_mock_config(self, tmp_path, config: dict) -> Path:
        """Create a mock MCP config file."""
        config_path = tmp_path / "claude_desktop_config.json"
        config_path.write_text(json.dumps(config, indent=2))
        return config_path

    def test_install_rewrites_config(self, tmp_path):
        """Install should rewrite server commands to use proxy."""
        config = {
            "mcpServers": {
                "filesystem": {
                    "command": "node",
                    "args": ["server.js"],
                },
                "weather": {
                    "command": "python",
                    "args": ["weather.py"],
                },
            }
        }
        config_path = self._create_mock_config(tmp_path, config)

        # Mock config paths to use our temp dir
        with patch("proxy.installer._get_config_paths", return_value={
            "test": config_path,
        }):
            result = install_proxy(dry_run=False)

        assert result["servers_proxied"] == 2

        # Verify config was rewritten
        new_config = json.loads(config_path.read_text())
        for server_name, server_config in new_config["mcpServers"].items():
            assert server_config["_crossfire_proxied"] is True
            assert server_config["_crossfire_original_command"] in ("node", "python")

    def test_install_creates_backup(self, tmp_path):
        """Install should create backup of original config."""
        config = {"mcpServers": {"test": {"command": "node", "args": []}}}
        config_path = self._create_mock_config(tmp_path, config)

        with patch("proxy.installer._get_config_paths", return_value={
            "test": config_path,
        }):
            install_proxy(dry_run=False)

        backup_path = config_path.with_suffix(".json.crossfire-backup")
        assert backup_path.exists()
        assert json.loads(backup_path.read_text()) == config

    def test_install_dry_run(self, tmp_path):
        """Dry run should not modify files."""
        config = {"mcpServers": {"test": {"command": "node", "args": []}}}
        config_path = self._create_mock_config(tmp_path, config)

        with patch("proxy.installer._get_config_paths", return_value={
            "test": config_path,
        }):
            result = install_proxy(dry_run=True)

        # Config should be unchanged
        assert json.loads(config_path.read_text()) == config
        assert result["servers_proxied"] == 1  # Would have proxied

    def test_install_idempotent(self, tmp_path):
        """Double install should skip already-proxied servers."""
        config = {"mcpServers": {"test": {"command": "node", "args": []}}}
        config_path = self._create_mock_config(tmp_path, config)

        with patch("proxy.installer._get_config_paths", return_value={
            "test": config_path,
        }):
            result1 = install_proxy(dry_run=False)
            result2 = install_proxy(dry_run=False)

        assert result1["servers_proxied"] == 1
        assert result2["servers_proxied"] == 0  # Already proxied

    def test_uninstall_restores_from_backup(self, tmp_path):
        """Uninstall should restore original config from backup."""
        original_config = {"mcpServers": {"test": {"command": "node", "args": ["original.js"]}}}
        config_path = self._create_mock_config(tmp_path, original_config)

        with patch("proxy.installer._get_config_paths", return_value={
            "test": config_path,
        }):
            install_proxy(dry_run=False)
            uninstall_proxy()

        # Config should be restored to original
        restored = json.loads(config_path.read_text())
        assert restored == original_config

    def test_no_backup_overwrite(self, tmp_path):
        """Should not overwrite existing backup on re-install."""
        config = {"mcpServers": {"test": {"command": "node", "args": []}}}
        config_path = self._create_mock_config(tmp_path, config)
        backup_path = config_path.with_suffix(".json.crossfire-backup")

        # Create a backup manually
        backup_content = {"original": True}
        backup_path.write_text(json.dumps(backup_content))

        with patch("proxy.installer._get_config_paths", return_value={
            "test": config_path,
        }):
            install_proxy(dry_run=False)

        # Backup should still be the original, not overwritten
        assert json.loads(backup_path.read_text()) == backup_content
