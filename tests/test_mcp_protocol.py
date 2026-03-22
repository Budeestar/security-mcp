"""
Tests for MCP protocol message framing.

Tests both NDJSON (default, MCP SDK v1.25+) and legacy Content-Length formats.
"""

import pytest
import asyncio
import json
from proxy.mcp_protocol import (
    read_message,
    write_message,
    write_message_async,
    MCPProtocolError,
    MAX_MESSAGE_SIZE,
)


def make_framed_message(body_dict: dict) -> bytes:
    """Helper: create a properly framed Content-Length MCP message (legacy)."""
    body = json.dumps(body_dict).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("utf-8") + body


def make_ndjson_message(body_dict: dict) -> bytes:
    """Helper: create an NDJSON MCP message (modern)."""
    return (json.dumps(body_dict, separators=(",", ":")) + "\n").encode("utf-8")


class TestWriteMessage:
    """Tests for write_message serialization."""

    def test_basic_ndjson(self):
        """Default format should be NDJSON (newline-delimited JSON)."""
        msg = {"jsonrpc": "2.0", "method": "tools/list", "id": 1}
        result = write_message(msg)

        # Should NOT have Content-Length header
        assert b"Content-Length:" not in result
        # Should end with newline
        assert result.endswith(b"\n")
        # Should be valid JSON
        parsed = json.loads(result.decode("utf-8").strip())
        assert parsed == msg

    def test_content_length_format(self):
        """Legacy Content-Length format should work when explicitly requested."""
        msg = {"jsonrpc": "2.0", "method": "tools/list", "id": 1}
        result = write_message(msg, use_content_length=True)

        # Should have Content-Length header
        assert b"Content-Length:" in result
        assert b"\r\n\r\n" in result

        # Parse it back
        header, body = result.split(b"\r\n\r\n", 1)
        length = int(header.decode().split(":")[1].strip())
        assert length == len(body)
        assert json.loads(body) == msg

    def test_unicode_content(self):
        """Unicode content should be properly handled in NDJSON."""
        msg = {"method": "test", "params": {"text": "こんにちは 🌍"}}
        result = write_message(msg)
        parsed = json.loads(result.decode("utf-8").strip())
        assert parsed["params"]["text"] == "こんにちは 🌍"

    def test_empty_dict(self):
        """Empty dict should work in NDJSON."""
        result = write_message({})
        assert json.loads(result.decode("utf-8").strip()) == {}


class TestReadMessage:
    """Tests for read_message parsing — both NDJSON and Content-Length."""

    # ── NDJSON format tests ──────────────────────────────────────────

    @pytest.mark.asyncio
    async def test_ndjson_message(self):
        """NDJSON message (line starting with '{') should parse correctly."""
        msg = {"jsonrpc": "2.0", "method": "tools/list", "id": 1}
        data = make_ndjson_message(msg)

        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()

        result = await read_message(reader)
        assert result == msg

    @pytest.mark.asyncio
    async def test_ndjson_multiple_messages(self):
        """Multiple NDJSON lines should be read sequentially."""
        msg1 = {"id": 1}
        msg2 = {"id": 2}
        data = make_ndjson_message(msg1) + make_ndjson_message(msg2)

        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()

        result1 = await read_message(reader)
        result2 = await read_message(reader)
        assert result1 == msg1
        assert result2 == msg2

    @pytest.mark.asyncio
    async def test_ndjson_skips_empty_lines(self):
        """Empty lines between NDJSON messages should be skipped."""
        msg = {"id": 42}
        data = b"\n\n" + make_ndjson_message(msg)

        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()

        result = await read_message(reader)
        assert result == msg

    # ── Content-Length format tests ───────────────────────────────────

    @pytest.mark.asyncio
    async def test_content_length_message(self):
        """Legacy Content-Length framed message should parse correctly."""
        msg = {"jsonrpc": "2.0", "method": "tools/list", "id": 1}
        data = make_framed_message(msg)

        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()

        result = await read_message(reader)
        assert result == msg

    @pytest.mark.asyncio
    async def test_eof_returns_none(self):
        """EOF should return None."""
        reader = asyncio.StreamReader()
        reader.feed_eof()

        result = await read_message(reader)
        assert result is None

    @pytest.mark.asyncio
    async def test_invalid_json(self):
        """Invalid JSON body should raise MCPProtocolError."""
        data = b"Content-Length: 5\r\n\r\nhello"

        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()

        with pytest.raises(MCPProtocolError, match="Invalid JSON"):
            await read_message(reader)

    @pytest.mark.asyncio
    async def test_non_dict_json(self):
        """Non-dict JSON should raise MCPProtocolError."""
        body = b'[1, 2, 3]'
        header = f"Content-Length: {len(body)}\r\n\r\n".encode()

        reader = asyncio.StreamReader()
        reader.feed_data(header + body)
        reader.feed_eof()

        with pytest.raises(MCPProtocolError, match="must be a JSON object"):
            await read_message(reader)

    @pytest.mark.asyncio
    async def test_negative_content_length(self):
        """Negative Content-Length should raise MCPProtocolError."""
        data = b"Content-Length: -1\r\n\r\n"

        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()

        with pytest.raises(MCPProtocolError, match="Negative"):
            await read_message(reader)

    @pytest.mark.asyncio
    async def test_oversized_message(self):
        """Message exceeding MAX_MESSAGE_SIZE should raise."""
        huge_size = MAX_MESSAGE_SIZE + 1
        data = f"Content-Length: {huge_size}\r\n\r\n".encode()

        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()

        with pytest.raises(MCPProtocolError, match="exceeds maximum"):
            await read_message(reader)

    @pytest.mark.asyncio
    async def test_content_length_mismatch(self):
        """Content-Length mismatch should raise incomplete error."""
        body = b'{"test": true}'
        # Claim more bytes than we provide
        header = f"Content-Length: {len(body) + 100}\r\n\r\n".encode()

        reader = asyncio.StreamReader()
        reader.feed_data(header + body)
        reader.feed_eof()

        with pytest.raises(MCPProtocolError, match="Incomplete"):
            await read_message(reader)

    @pytest.mark.asyncio
    async def test_multiple_messages(self):
        """Should read multiple sequential messages."""
        msg1 = {"id": 1}
        msg2 = {"id": 2}
        data = make_framed_message(msg1) + make_framed_message(msg2)

        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()

        result1 = await read_message(reader)
        result2 = await read_message(reader)
        assert result1 == msg1
        assert result2 == msg2


class TestRoundTrip:
    """Test write → read round trip."""

    @pytest.mark.asyncio
    async def test_roundtrip_ndjson(self):
        """Message should survive write → read cycle in NDJSON format."""
        original = {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {"path": "/tmp/test.txt"},
            },
        }

        framed = write_message(original)
        reader = asyncio.StreamReader()
        reader.feed_data(framed)
        reader.feed_eof()

        parsed = await read_message(reader)
        assert parsed == original

    @pytest.mark.asyncio
    async def test_roundtrip_content_length(self):
        """Message should survive write → read cycle in Content-Length format."""
        original = {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "initialize",
        }

        framed = write_message(original, use_content_length=True)
        reader = asyncio.StreamReader()
        reader.feed_data(framed)
        reader.feed_eof()

        parsed = await read_message(reader)
        assert parsed == original
