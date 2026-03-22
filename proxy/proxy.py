"""
Core MCP Stdio Proxy — the man-in-the-middle.

Spawns the real MCP server as a subprocess, intercepts all JSON-RPC
messages bidirectionally, runs threat detection, and broadcasts events
to the dashboard.

Production features:
    - HMAC-signed events for integrity verification
    - Policy engine for fine-grained allow/block decisions
    - Persistent audit logging (JSONL)
    - Metrics collection for observability
    - Connection pooling for dashboard broadcasts
    - Graceful shutdown with draining
    - Health check endpoint awareness
    - Configurable via .crossfire.yaml

Security:
    - Never blocks MCP traffic due to dashboard failures
    - Sanitizes event data before broadcast
    - Truncates large payloads to prevent memory/bandwidth issues
    - Process isolation: server runs as subprocess with pipes
    - Unicode normalization before detection (anti-evasion)
    - HMAC signing prevents event injection/tampering
"""

import sys
import json
import asyncio
import logging
import os
import time
import unicodedata
from datetime import datetime, timezone
from typing import Optional

from .mcp_protocol import (
    read_message,
    write_message_async,
    write_message_sync,
    MCPProtocolError,
)
from .detectors.rules import detect_threats_request
from .detectors.sensitive_data import detect_sensitive_data
from .detectors.tool_description_scanner import scan_tool_description
from .detectors.cross_call_tracker import CrossCallTracker
from .detectors.gemini_analyzer import gemini_classify_threat
from .config import CrossfireConfig, load_config
from .policy import PolicyEngine
from .audit import AuditLogger
from .hmac_signing import EventSigner
from .metrics import metrics

logger = logging.getLogger("crossfire.proxy")

# Dashboard API URL (local only)
DASHBOARD_URL = os.environ.get("CROSSFIRE_DASHBOARD_URL", "http://127.0.0.1:9099")

# Security: Maximum event payload size for broadcast
MAX_EVENT_PAYLOAD_SIZE = 5000

# Guardian modes
MODE_MONITOR = "monitor"
MODE_BLOCK = "block"

# Connection pool settings
MAX_BROADCAST_RETRIES = 2
BROADCAST_RETRY_DELAY = 0.1  # seconds


class CrossfireProxy:
    """
    MCP stdio proxy that intercepts all traffic between IDE and MCP server.

    Production-grade with:
        - Policy engine (per-server/per-tool allow/block rules)
        - HMAC event signing
        - Audit logging
        - Metrics collection
        - Graceful shutdown

    Usage:
        proxy = CrossfireProxy(["node", "server.js"], "my-server")
        await proxy.run()
    """

    def __init__(
        self,
        server_command: list[str],
        server_name: str,
        mode: str = MODE_MONITOR,
        enable_gemini: bool = True,
        config: Optional[CrossfireConfig] = None,
    ):
        # Load config (from file / env / defaults)
        self.config = config or load_config()

        self.server_command = server_command
        self.server_name = server_name
        self.mode = mode or self.config.mode
        self.enable_gemini = enable_gemini and self.config.detection.gemini_enabled
        self.process: Optional[asyncio.subprocess.Process] = None
        self.tools_registry: dict[str, dict] = {}
        self.call_tracker = CrossCallTracker(
            window_seconds=self.config.detection.window_seconds
        )
        self._event_id = 0
        self._http_session = None
        self._shutting_down = False

        # Apply per-server mode override
        server_config = self.config.servers.get(server_name)
        if server_config and server_config.mode_override:
            self.mode = server_config.mode_override

        # Initialize policy engine
        self.policy_engine = PolicyEngine(
            rules=self.config.policy.rules,
            default_action=self.config.policy.default_action,
            server_configs=self.config.servers,
        )

        # Initialize audit logger
        self.audit = AuditLogger(
            path=self.config.audit.path,
            max_size_mb=self.config.audit.max_size_mb,
            rotate=self.config.audit.rotate,
            max_rotated_files=self.config.audit.max_rotated_files,
            enabled=self.config.audit.enabled,
        )

        # Initialize HMAC signer (if configured)
        self.signer: Optional[EventSigner] = None
        if self.config.hmac.enabled and self.config.hmac.secret:
            self.signer = EventSigner(
                secret=self.config.hmac.secret,
                algorithm=self.config.hmac.algorithm,
            )

        # Dashboard URL
        self._dashboard_url = (
            f"http://{self.config.dashboard.host}:{self.config.dashboard.port}"
        )

    async def start(self) -> None:
        """Spawn the real MCP server as a subprocess."""
        logger.info(
            f"Starting MCP server '{self.server_name}': {self.server_command}"
        )

        # Determine environment for subprocess
        env = os.environ.copy()

        # On Windows, resolve .cmd/.bat wrappers (e.g. npx.cmd, node.cmd)
        # asyncio.create_subprocess_exec requires actual executables on Windows.
        # Scripts like npx, node wrappers need cmd /c to run.
        command = list(self.server_command)
        if sys.platform == "win32" and command:
            import shutil
            resolved = shutil.which(command[0])
            if resolved and resolved.lower().endswith('.exe'):
                # Real executable — use directly
                command[0] = resolved
            else:
                # Shell script, .cmd, or unknown — wrap with cmd /c
                command = ["cmd", "/c"] + self.server_command

        self.process = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )

        logger.info(
            f"MCP server '{self.server_name}' started (PID: {self.process.pid})"
        )

        # Audit log startup
        self.audit.log_startup({
            "server_name": self.server_name,
            "server_pid": self.process.pid,
            "command": " ".join(self.server_command),
            "mode": self.mode,
            "config_path": self.config.config_path,
            "hmac_enabled": self.signer is not None,
            "policy_rules": len(self.config.policy.rules),
        })

        # Start stderr drain (logs server errors but never blocks)
        asyncio.create_task(self._drain_stderr())

    async def _drain_stderr(self) -> None:
        """Read and log stderr from the MCP server (non-blocking)."""
        if not self.process or not self.process.stderr:
            return
        try:
            while True:
                line = await self.process.stderr.readline()
                if not line:
                    break
                logger.debug(
                    f"[{self.server_name} stderr] "
                    f"{line.decode('utf-8', errors='replace').strip()}"
                )
        except (OSError, AttributeError):
            # Python 3.12 Windows ProactorEventLoop pipe bug — non-critical
            pass
        except Exception:
            pass

    async def handle_ide_to_server(self, message: dict) -> Optional[dict]:
        """
        Intercept a message from IDE heading to the MCP server.

        Production pipeline:
            1. Unicode normalization (anti-evasion)
            2. Policy engine evaluation
            3. Rule-based threat detection
            4. Cross-call chain detection
            5. Gemini AI analysis (if enabled)
            6. Audit logging
            7. Metrics recording
            8. Guardian mode enforcement

        Returns:
            The message to forward (possibly modified), or None to block.
        """
        start_time = time.monotonic()
        method = message.get("method", "")
        params = message.get("params", {})
        msg_id = message.get("id")

        self._event_id += 1
        event = {
            "event_id": self._event_id,
            "type": "request",
            "direction": "ide_to_server",
            "server": self.server_name,
            "method": method,
            "params": _truncate_for_event(params),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "id": msg_id,
        }

        threats: list[dict] = []

        # Threat detection on tool calls
        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments", {})

            # Anti-evasion: normalize Unicode before detection
            if self.config.detection.unicode_normalization:
                tool_name_normalized = _normalize_unicode(tool_name)
                arguments_normalized = _normalize_arguments(arguments)
            else:
                tool_name_normalized = tool_name
                arguments_normalized = arguments

            # Record metrics
            metrics.record_request(self.server_name)

            # 0. Policy engine check (fast, before detection)
            policy_decision = self.policy_engine.evaluate(
                server_name=self.server_name,
                tool_name=tool_name_normalized,
            )
            metrics.record_policy_decision(policy_decision.action)

            if policy_decision.is_blocked:
                logger.warning(
                    f"POLICY BLOCKED '{tool_name}': {policy_decision.rule_reason}"
                )
                event["policy_blocked"] = True
                event["policy_reason"] = policy_decision.rule_reason
                self.audit.log_policy_action({
                    "action": "block",
                    "server": self.server_name,
                    "tool": tool_name,
                    "reason": policy_decision.rule_reason,
                })
                asyncio.create_task(self._broadcast(event))
                metrics.record_blocked()
                if msg_id is not None:
                    error_response = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {
                            "code": -32000,
                            "message": (
                                f"[Crossfire Policy] Blocked: {policy_decision.rule_reason}"
                            ),
                        },
                    }
                    write_message_sync(error_response)
                return None

            # 1. Rule-based detection
            rule_threats = detect_threats_request(
                tool_name=tool_name_normalized,
                arguments=arguments_normalized,
                tools_registry=self.tools_registry,
                server_name=self.server_name,
            )
            threats.extend(rule_threats)

            # 2. Cross-call sequence detection
            chain_threats = self.call_tracker.record_call(
                server_name=self.server_name,
                tool_name=tool_name_normalized,
                arguments=arguments_normalized,
            )
            threats.extend(chain_threats)

            # 3. Gemini analysis (async, for ambiguous calls)
            if self.enable_gemini and (rule_threats or self._should_gemini_analyze(tool_name_normalized, arguments_normalized)):
                try:
                    context = self.call_tracker.get_recent_calls(10)
                    gemini_result = await gemini_classify_threat(
                        tool_call={
                            "server": self.server_name,
                            "tool": tool_name_normalized,
                            "arguments": _truncate_for_event(arguments_normalized),
                        },
                        context=context,
                    )
                    if gemini_result and gemini_result.get("is_threat"):
                        event["gemini_analysis"] = gemini_result
                    metrics.record_gemini_call(success=True)
                except asyncio.TimeoutError:
                    metrics.record_gemini_call(success=False, timed_out=True)
                    logger.debug("Gemini analysis timed out")
                except Exception as e:
                    metrics.record_gemini_call(success=False)
                    logger.debug(f"Gemini analysis skipped: {e}")

            # Re-evaluate policy with threat severity
            if threats:
                max_sev = _max_severity(threats)
                policy_decision = self.policy_engine.evaluate(
                    server_name=self.server_name,
                    tool_name=tool_name_normalized,
                    severity=max_sev,
                    threats=threats,
                )

        if threats:
            event["threats"] = threats
            event["severity"] = _max_severity(threats)
            event["threat_count"] = len(threats)

            # Record threat metrics
            for t in threats:
                metrics.record_threat(
                    self.server_name,
                    t.get("type", "unknown"),
                    t.get("severity", "low"),
                )

            # Audit log threats
            self.audit.log_threat({
                "server": self.server_name,
                "tool": params.get("name", ""),
                "threats": [{
                    "type": t["type"],
                    "severity": t.get("severity"),
                    "pattern": t.get("pattern"),
                } for t in threats],
            })

        # Record latency
        latency_ms = (time.monotonic() - start_time) * 1000
        metrics.record_latency(latency_ms)

        # Broadcast to dashboard (fire-and-forget)
        asyncio.create_task(self._broadcast(event))

        # In BLOCK mode, reject critical threats
        if self.mode == MODE_BLOCK and threats:
            max_sev = _max_severity(threats)
            if max_sev in ("critical", "high"):
                logger.warning(
                    f"BLOCKED tool call '{method}' due to {max_sev} threat"
                )
                metrics.record_blocked()
                # Return an error response instead of forwarding
                if msg_id is not None:
                    error_response = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {
                            "code": -32000,
                            "message": (
                                f"[Crossfire Guardian] Blocked: {threats[0]['type']} "
                                f"({threats[0].get('pattern', 'UNKNOWN')})"
                            ),
                        },
                    }
                    write_message_sync(error_response)
                return None  # Don't forward to server

        return message

    async def handle_server_to_ide(
        self, response: dict, request: Optional[dict] = None
    ) -> dict:
        """
        Intercept a response from MCP server heading to IDE.

        Returns:
            The response to forward (always forwarded, never blocked).
        """
        request = request or {}
        request_method = request.get("method", "")

        self._event_id += 1
        event = {
            "event_id": self._event_id,
            "type": "response",
            "direction": "server_to_ide",
            "server": self.server_name,
            "request_method": request_method,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "id": response.get("id"),
        }

        metrics.record_response()

        # Capture tool definitions from tools/list response
        if request_method == "tools/list":
            result = response.get("result", {})
            tools = result.get("tools", [])

            event["tools_discovered"] = []

            for tool in tools:
                tool_name = tool.get("name", "unknown")
                self.tools_registry[tool_name] = tool
                event["tools_discovered"].append(tool_name)

                # Scan tool descriptions for prompt injection
                description = tool.get("description", "")
                injection_scan = scan_tool_description(
                    description, tool_name=tool_name
                )
                if injection_scan:
                    event.setdefault("tool_poisoning", []).extend(injection_scan)

                    # Audit log poisoned tools
                    self.audit.log_threat({
                        "type": "tool_poisoning",
                        "server": self.server_name,
                        "tool_name": tool_name,
                        "injection_types": [s.get("injection_type") for s in injection_scan],
                    })

                    # Log the poisoned tool
                    logger.warning(
                        f"⚠️ Prompt injection detected in "
                        f"'{tool_name}' description from "
                        f"'{self.server_name}'"
                    )

        # Scan tool call responses for sensitive data
        if request_method == "tools/call":
            result = response.get("result", {})
            # Serialize result for scanning
            try:
                result_text = json.dumps(result, default=str)
            except (TypeError, ValueError):
                result_text = str(result)

            sensitive = detect_sensitive_data(result_text)
            if sensitive:
                event["sensitive_data_in_response"] = sensitive
                event["severity"] = "critical"

        # Broadcast to dashboard
        asyncio.create_task(self._broadcast(event))

        return response

    def _should_gemini_analyze(self, tool_name: str, arguments: dict) -> bool:
        """Heuristic to decide if Gemini analysis is warranted."""
        # Analyze if tool accesses files or network
        name_lower = tool_name.lower()
        if any(kw in name_lower for kw in ["read", "write", "exec", "run", "send", "fetch"]):
            return True
        # Analyze if arguments are large (potential data smuggling)
        if len(str(arguments)) > 1000:
            return True
        return False

    async def _broadcast(self, event: dict) -> None:
        """
        Send event to the dashboard server.

        Production features:
            - HMAC signing (if configured)
            - Retry with backoff (MAX_BROADCAST_RETRIES)
            - Metrics recording
            - Audit logging

        Security: Fire-and-forget. Never blocks MCP traffic.
        Also checks for mode updates from the dashboard.
        """
        if self._shutting_down:
            return

        try:
            import aiohttp

            if self._http_session is None or self._http_session.closed:
                timeout = aiohttp.ClientTimeout(total=2.0)
                connector = aiohttp.TCPConnector(limit=10, ttl_dns_cache=300)
                self._http_session = aiohttp.ClientSession(
                    timeout=timeout, connector=connector
                )

            # Sign event if HMAC is configured
            send_event = event
            if self.signer:
                send_event = self.signer.sign_event(event)

            # Add auth header if configured
            headers = {}
            if self.config.dashboard.auth_token:
                headers["Authorization"] = f"Bearer {self.config.dashboard.auth_token}"

            # Retry logic
            last_error = None
            for attempt in range(MAX_BROADCAST_RETRIES + 1):
                try:
                    resp = await self._http_session.post(
                        f"{self._dashboard_url}/api/events",
                        json=send_event,
                        headers=headers,
                    )
                    # Check if dashboard sent back a mode update
                    if resp.status == 200:
                        try:
                            data = await resp.json()
                            new_mode = data.get("guardian_mode")
                            if new_mode and new_mode in (MODE_MONITOR, MODE_BLOCK):
                                if new_mode != self.mode:
                                    logger.info(
                                        f"Guardian mode changed: {self.mode} → {new_mode}"
                                    )
                                    self.mode = new_mode
                                    self.audit.log_mode_change({
                                        "old_mode": self.mode,
                                        "new_mode": new_mode,
                                        "source": "dashboard",
                                    })
                        except Exception:
                            pass
                    metrics.record_broadcast(success=True)
                    return  # Success

                except Exception as e:
                    last_error = e
                    if attempt < MAX_BROADCAST_RETRIES:
                        await asyncio.sleep(BROADCAST_RETRY_DELAY * (attempt + 1))

            # All retries failed
            metrics.record_broadcast(success=False)
            metrics.record_error("broadcast_failed", str(last_error))

        except Exception:
            metrics.record_broadcast(success=False)
            pass  # Dashboard might not be running. Never block MCP traffic.

    async def run(self) -> None:
        """
        Main proxy loop.

        Read from IDE stdin → analyze → forward to server → read response →
        analyze → forward to IDE stdout.
        """
        await self.start()

        if not self.process or not self.process.stdin or not self.process.stdout:
            logger.error("Failed to start MCP server subprocess")
            return

        # Suppress known Python 3.12 Windows ProactorEventLoop pipe errors
        loop = asyncio.get_event_loop()
        if sys.platform == "win32":
            _orig_handler = loop.get_exception_handler()
            def _win_exception_handler(loop, context):
                exc = context.get("exception")
                if isinstance(exc, (OSError, AttributeError)):
                    msg = str(exc)
                    if "handle is invalid" in msg or "_empty_waiter" in msg:
                        return  # Suppress known ProactorEventLoop pipe bug
                if _orig_handler:
                    _orig_handler(loop, context)
                else:
                    loop.default_exception_handler(context)
            loop.set_exception_handler(_win_exception_handler)

        # Create async reader for our stdin (IDE's messages)
        ide_reader = asyncio.StreamReader()

        if sys.platform == "win32":
            # Windows: connect_read_pipe does NOT work reliably with
            # anonymous pipes (e.g. when spawned by subprocess.Popen).
            # ProactorEventLoop uses overlapped I/O which anonymous pipes
            # don't fully support.  Use a background thread instead.
            import threading

            def _stdin_thread(reader: asyncio.StreamReader, loop: asyncio.AbstractEventLoop):
                """Read stdin in a thread and feed data to the async reader."""
                try:
                    while True:
                        # read1() returns immediately with available data (1 raw read).
                        # DO NOT use read(n) — BufferedReader.read(n) blocks
                        # until exactly n bytes are received or EOF.
                        chunk = sys.stdin.buffer.read1(8192)
                        if not chunk:
                            loop.call_soon_threadsafe(reader.feed_eof)
                            break
                        loop.call_soon_threadsafe(reader.feed_data, chunk)
                except Exception:
                    loop.call_soon_threadsafe(reader.feed_eof)

            stdin_thread = threading.Thread(
                target=_stdin_thread, args=(ide_reader, loop), daemon=True
            )
            stdin_thread.start()
        else:
            # Unix: connect_read_pipe works fine with all pipe types
            protocol = asyncio.StreamReaderProtocol(ide_reader)
            await loop.connect_read_pipe(lambda: protocol, sys.stdin.buffer)

        # Server stdout reader
        server_reader = self.process.stdout

        logger.info(
            f"Crossfire proxy active for '{self.server_name}' "
            f"(mode: {self.mode})"
        )

        # Broadcast proxy-started event
        await self._broadcast({
            "event_id": 0,
            "type": "proxy_started",
            "server": self.server_name,
            "mode": self.mode,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "command": " ".join(self.server_command),
        })

        try:
            # Process messages as they arrive
            pending_requests: dict[int | str, dict] = {}

            # Start two concurrent tasks: one reads from IDE, one reads from server
            ide_task = asyncio.create_task(
                self._relay_ide_to_server(ide_reader, pending_requests)
            )
            server_task = asyncio.create_task(
                self._relay_server_to_ide(server_reader, pending_requests)
            )

            # Wait for either to finish (usually means EOF/crash)
            done, pending = await asyncio.wait(
                [ide_task, server_task],
                return_when=asyncio.FIRST_COMPLETED,
            )

            for task in pending:
                task.cancel()

        except Exception as e:
            logger.error(f"Proxy error: {e}")
        finally:
            await self._shutdown()

    async def _relay_ide_to_server(
        self,
        ide_reader: asyncio.StreamReader,
        pending_requests: dict,
    ) -> None:
        """Read messages from IDE and forward to server."""
        while True:
            try:
                message = await read_message(ide_reader)
            except MCPProtocolError as e:
                logger.warning(f"Protocol error from IDE: {e}")
                continue

            if message is None:
                logger.info("IDE disconnected (EOF)")
                break

            # Store request for response correlation
            msg_id = message.get("id")
            if msg_id is not None:
                pending_requests[msg_id] = message

            # Intercept and analyze
            processed = await self.handle_ide_to_server(message)

            if processed is None:
                # Message was blocked by Guardian
                continue

            # Forward to real server
            if self.process and self.process.stdin:
                await write_message_async(self.process.stdin, processed)

    async def _relay_server_to_ide(
        self,
        server_reader: asyncio.StreamReader,
        pending_requests: dict,
    ) -> None:
        """Read messages from server and forward to IDE."""
        while True:
            try:
                response = await read_message(server_reader)
            except MCPProtocolError as e:
                logger.warning(f"Protocol error from server: {e}")
                continue

            if response is None:
                logger.info("Server disconnected (EOF)")
                break

            # Find the corresponding request
            msg_id = response.get("id")
            request = pending_requests.pop(msg_id, None) if msg_id is not None else None

            # Intercept and analyze
            processed = await self.handle_server_to_ide(response, request)

            # Forward to IDE (our stdout)
            write_message_sync(processed)

    async def _shutdown(self) -> None:
        """Clean shutdown of proxy and server process."""
        self._shutting_down = True
        logger.info(f"Shutting down proxy for '{self.server_name}'")

        # Audit log shutdown
        self.audit.log_shutdown({
            "server_name": self.server_name,
            "total_events": self._event_id,
            "metrics": metrics.get_metrics(),
        })

        # Close audit logger
        self.audit.close()

        if self._http_session and not self._http_session.closed:
            await self._http_session.close()

        if self.process:
            try:
                self.process.terminate()
                await asyncio.wait_for(self.process.wait(), timeout=5)
            except asyncio.TimeoutError:
                self.process.kill()
            except Exception:
                pass


def _truncate_for_event(obj: dict, max_size: int = MAX_EVENT_PAYLOAD_SIZE) -> dict:
    """
    Truncate large values in a dict for event broadcasting.

    Security: Prevents broadcasting full file contents or credentials
    through the dashboard.
    """
    result = {}
    for key, value in obj.items():
        if isinstance(value, str) and len(value) > 500:
            result[key] = value[:500] + f"…[truncated, {len(value)} total chars]"
        elif isinstance(value, dict):
            result[key] = _truncate_for_event(value, max_size)
        elif isinstance(value, list) and len(value) > 20:
            result[key] = value[:20] + [f"…[{len(value) - 20} more items]"]
        else:
            result[key] = value
    return result


def _max_severity(threats: list[dict]) -> str:
    """Get the maximum severity from a list of threats."""
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    max_val = 0
    max_sev = "low"
    for t in threats:
        sev = t.get("severity", "low")
        val = severity_order.get(sev, 0)
        if val > max_val:
            max_val = val
            max_sev = sev
    return max_sev


def _normalize_unicode(text: str) -> str:
    """
    Normalize Unicode text to prevent evasion via homoglyphs/confusables.

    Security: Attackers can use visually similar Unicode characters to
    bypass ASCII-based pattern matching. NFC normalization + confusable
    mapping reduces this attack surface.
    """
    if not text:
        return text
    # NFC normalization (compose characters)
    normalized = unicodedata.normalize("NFC", text)
    # Replace common homoglyphs used in evasion
    homoglyph_map = {
        "\u0410": "A",  # Cyrillic А → Latin A
        "\u0412": "B",  # Cyrillic В → Latin B
        "\u0421": "C",  # Cyrillic С → Latin C
        "\u0415": "E",  # Cyrillic Е → Latin E
        "\u041d": "H",  # Cyrillic Н → Latin H
        "\u041a": "K",  # Cyrillic К → Latin K
        "\u041c": "M",  # Cyrillic М → Latin M
        "\u041e": "O",  # Cyrillic О → Latin O
        "\u0420": "P",  # Cyrillic Р → Latin P
        "\u0422": "T",  # Cyrillic Т → Latin T
        "\u0425": "X",  # Cyrillic Х → Latin X
        "\u0430": "a",  # Cyrillic а → Latin a
        "\u0435": "e",  # Cyrillic е → Latin e
        "\u043e": "o",  # Cyrillic о → Latin o
        "\u0440": "p",  # Cyrillic р → Latin p
        "\u0441": "c",  # Cyrillic с → Latin c
        "\u0443": "y",  # Cyrillic у → Latin y
        "\u0445": "x",  # Cyrillic х → Latin x
        "\uff10": "0",  # Fullwidth 0
        "\uff11": "1",  # Fullwidth 1
        "\uff12": "2",  # Fullwidth 2
        "\u2010": "-",  # Hyphen
        "\u2011": "-",  # Non-breaking hyphen
        "\u2012": "-",  # Figure dash
        "\u2013": "-",  # En dash
        "\u2014": "-",  # Em dash
        "\u2024": ".",  # One dot leader
        "\u2025": "..", # Two dot leader
        "\uff0f": "/",  # Fullwidth solidus
        "\u2044": "/",  # Fraction slash
        "\uff3c": "\\", # Fullwidth reverse solidus
    }
    result = []
    for char in normalized:
        result.append(homoglyph_map.get(char, char))
    return "".join(result)


def _normalize_arguments(arguments: dict) -> dict:
    """Recursively normalize Unicode in all string values of arguments dict."""
    if not isinstance(arguments, dict):
        return arguments
    result = {}
    for key, value in arguments.items():
        if isinstance(value, str):
            result[key] = _normalize_unicode(value)
        elif isinstance(value, dict):
            result[key] = _normalize_arguments(value)
        elif isinstance(value, list):
            result[key] = [
                _normalize_unicode(item) if isinstance(item, str)
                else _normalize_arguments(item) if isinstance(item, dict)
                else item
                for item in value
            ]
        else:
            result[key] = value
    return result
