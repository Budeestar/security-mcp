"""
MCP JSON-RPC Protocol Handler.

Supports two wire formats used by MCP stdio transport:

1. **NDJSON** (MCP SDK v1.25+, current standard):
       {"jsonrpc":"2.0","id":1,...}\\n

2. **Content-Length** (legacy, MCP SDK <1.25):
       Content-Length: <N>\\r\\n
       \\r\\n
       <N bytes of JSON body>

The reader auto-detects the format from the first byte of each message.
The writer outputs NDJSON by default (matching modern MCP SDK behavior),
with Content-Length available as an option for backward compatibility.

Security:
    - Maximum message size limit (10MB) to prevent memory exhaustion
    - Validates JSON structure before returning
    - Maximum header line size (1KB, prevents header injection)
"""

import json
import asyncio
import sys
import logging
from typing import Optional

logger = logging.getLogger("crossfire.protocol")

# Security: Maximum message size to prevent memory exhaustion (10MB)
MAX_MESSAGE_SIZE = 10 * 1024 * 1024

# Security: Maximum header line size (1KB, prevents header injection)
MAX_HEADER_LINE_SIZE = 1024


class MCPProtocolError(Exception):
    """Raised when MCP protocol framing is invalid."""
    pass


async def read_message(reader: asyncio.StreamReader) -> Optional[dict]:
    """
    Read a single MCP JSON-RPC message from an async stream reader.

    Auto-detects wire format:
      - If the line starts with '{', treats it as NDJSON
      - If the line starts with 'C' (Content-Length:), uses legacy framing

    Returns:
        Parsed JSON dict, or None if EOF reached.

    Raises:
        MCPProtocolError: If framing is invalid or message exceeds size limit.
    """
    while True:
        try:
            line = await reader.readline()
        except (ConnectionError, asyncio.IncompleteReadError):
            return None

        if not line:
            return None  # EOF

        # Security: Reject oversized lines
        if len(line) > MAX_MESSAGE_SIZE:
            raise MCPProtocolError(
                f"Line exceeds maximum size ({len(line)} > {MAX_MESSAGE_SIZE})"
            )

        line_str = line.decode("utf-8", errors="replace").strip()

        # Skip empty lines
        if not line_str:
            continue

        # ── NDJSON format: line starts with '{' ──────────────────────
        if line_str.startswith("{"):
            return _parse_json_line(line_str)

        # ── Content-Length format: legacy framing ────────────────────
        if line_str.lower().startswith("content-length:"):
            return await _read_content_length_body(reader, line_str)

        # Unknown format — skip (could be server stderr leaking)
        logger.debug(f"Skipping unrecognized line: {line_str[:80]!r}")
        continue


def _parse_json_line(line_str: str) -> dict:
    """Parse a single NDJSON line into a JSON-RPC message dict."""
    try:
        message = json.loads(line_str)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise MCPProtocolError(f"Invalid JSON in NDJSON line: {e}")

    if not isinstance(message, dict):
        raise MCPProtocolError(
            f"Message must be a JSON object, got {type(message).__name__}"
        )
    return message


async def _read_content_length_body(
    reader: asyncio.StreamReader, header_line: str
) -> dict:
    """Read a Content-Length framed message body (legacy format)."""
    try:
        value = header_line.split(":", 1)[1].strip()
        content_length = int(value)
    except (ValueError, IndexError):
        raise MCPProtocolError(
            f"Invalid Content-Length header: {header_line!r}"
        )

    if content_length > MAX_MESSAGE_SIZE:
        raise MCPProtocolError(
            f"Message size {content_length} exceeds maximum "
            f"({MAX_MESSAGE_SIZE} bytes)"
        )
    if content_length < 0:
        raise MCPProtocolError(f"Negative Content-Length: {content_length}")

    # Read remaining header lines until empty line
    while True:
        try:
            hdr = await reader.readline()
        except (ConnectionError, asyncio.IncompleteReadError):
            return None
        if not hdr:
            return None
        if len(hdr) > MAX_HEADER_LINE_SIZE:
            raise MCPProtocolError(
                f"Header line exceeds maximum ({len(hdr)} > {MAX_HEADER_LINE_SIZE})"
            )
        if hdr.strip() == b"":
            break

    # Read body
    try:
        body = await reader.readexactly(content_length)
    except asyncio.IncompleteReadError as e:
        raise MCPProtocolError(
            f"Incomplete body: expected {content_length}, got {len(e.partial)}"
        )
    except (ConnectionError, BrokenPipeError):
        return None

    try:
        message = json.loads(body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise MCPProtocolError(f"Invalid JSON in message body: {e}")

    if not isinstance(message, dict):
        raise MCPProtocolError(
            f"Message must be a JSON object, got {type(message).__name__}"
        )
    return message


# ── Writers ──────────────────────────────────────────────────────────


def write_message(message: dict, *, use_content_length: bool = False) -> bytes:
    """
    Serialize a JSON-RPC message.

    Args:
        message: JSON-serializable dict to send.
        use_content_length: If True, use legacy Content-Length framing.
                            If False (default), use NDJSON format.

    Returns:
        Bytes ready to write to stdout/stdin.
    """
    body = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if use_content_length:
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("utf-8")
        return header + body
    else:
        return body + b"\n"


async def write_message_async(
    writer: asyncio.StreamWriter,
    message: dict,
    *,
    use_content_length: bool = False,
) -> None:
    """
    Write a JSON-RPC message to an async writer.

    Args:
        writer: Async stream writer (process stdin or stdout).
        message: JSON-serializable dict to send.
        use_content_length: If True, use legacy Content-Length framing.
    """
    data = write_message(message, use_content_length=use_content_length)
    writer.write(data)
    await writer.drain()


def write_message_sync(
    message: dict, *, use_content_length: bool = False
) -> None:
    """
    Write a JSON-RPC message to stdout (sync).

    Used when the proxy needs to write back to the IDE's stdout synchronously.

    Args:
        message: JSON-serializable dict to send.
        use_content_length: If True, use legacy Content-Length framing.
    """
    data = write_message(message, use_content_length=use_content_length)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
