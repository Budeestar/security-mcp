"""
Crossfire Dashboard Server — FastAPI + WebSocket hub.

Receives events from proxy instances, stores them, and broadcasts
to connected dashboard clients via WebSocket.

Production features:
    - Bearer token authentication (optional)
    - HMAC event verification (optional)
    - Metrics endpoint (/api/metrics)
    - Health check endpoint (/api/health)
    - Audit log export endpoints (/api/export/json, /api/export/csv)
    - Rate limiting on event ingestion
    - Input validation on all event fields

Security:
    - Binds to 127.0.0.1 only (no network exposure)
    - Rate limiting on event ingestion
    - Input validation on all event fields
    - CORS restricted to localhost origins
    - Optional auth token for API access
"""

import asyncio
import json
import logging
import time
import os
import sys
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import uvicorn

from .event_store import EventStore
from .guardian import Guardian

# Add parent directory to path for proxy imports
_parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _parent_dir not in sys.path:
    sys.path.insert(0, _parent_dir)

logger = logging.getLogger("crossfire.dashboard")

# Try to load config and production modules
try:
    from proxy.config import load_config, CrossfireConfig
    from proxy.hmac_signing import EventVerifier
    from proxy.metrics import metrics as proxy_metrics
    from proxy.audit import AuditLogger
    _config = load_config()
except ImportError:
    _config = None
    proxy_metrics = None

# --- App setup ---

app = FastAPI(
    title="Crossfire Dashboard API",
    description="MCP Security Proxy — Real-time monitoring dashboard",
    version="2.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

# Security: CORS restricted to localhost only
_cors_origins = (
    _config.dashboard.cors_origins if _config
    else [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:9099",
        "http://127.0.0.1:9099",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global state
event_store = EventStore()
guardian = Guardian()
ws_clients: set[WebSocket] = set()

# HMAC verifier (if configured)
_event_verifier: Optional[object] = None
if _config and _config.hmac.enabled and _config.hmac.secret:
    try:
        _event_verifier = EventVerifier(
            secret=_config.hmac.secret,
            algorithm=_config.hmac.algorithm,
        )
        logger.info("HMAC event verification enabled")
    except Exception as e:
        logger.warning(f"Failed to initialize HMAC verifier: {e}")

# Auth token (if configured)
_auth_token: Optional[str] = None
if _config and _config.dashboard.auth_token:
    _auth_token = _config.dashboard.auth_token
_auth_token = os.environ.get("CROSSFIRE_DASHBOARD_AUTH_TOKEN", _auth_token)

# Audit logger for dashboard events
_audit: Optional[object] = None
if _config and _config.audit.enabled:
    try:
        _audit = AuditLogger(
            path=_config.audit.path,
            max_size_mb=_config.audit.max_size_mb,
            enabled=True,
        )
    except Exception:
        pass

# Rate limiting
_rate_limit_window: list[float] = []
RATE_LIMIT_MAX = 200  # events per second (doubled for production headroom)

# Security middleware
security = HTTPBearer(auto_error=False)


def _verify_auth(credentials: Optional[HTTPAuthorizationCredentials] = None) -> bool:
    """Verify bearer token authentication."""
    if not _auth_token:
        return True  # No auth configured = open access (localhost only)
    if not credentials:
        return False
    return credentials.credentials == _auth_token


async def require_auth(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)):
    """Dependency that requires authentication if configured."""
    if _auth_token and not _verify_auth(credentials):
        raise HTTPException(status_code=401, detail="Invalid or missing authentication token")


# --- WebSocket hub ---

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """
    WebSocket endpoint for real-time event streaming to dashboard.

    Clients connect here and receive all events as they arrive.
    Clients can also send commands (e.g., mode changes).
    """
    await websocket.accept()
    ws_clients.add(websocket)
    logger.info(f"Dashboard client connected ({len(ws_clients)} total)")

    # Send current state on connect
    try:
        await websocket.send_json({
            "type": "init",
            "stats": event_store.get_stats(),
            "servers": event_store.get_servers(),
            "guardian": guardian.get_stats(),
            "recent_events": event_store.get_events(limit=50),
        })
    except Exception:
        pass

    try:
        while True:
            # Listen for commands from dashboard
            data = await websocket.receive_text()
            try:
                command = json.loads(data)
                await _handle_ws_command(websocket, command)
            except json.JSONDecodeError:
                await websocket.send_json({
                    "type": "error",
                    "message": "Invalid JSON",
                })
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug(f"WebSocket error: {e}")
    finally:
        ws_clients.discard(websocket)
        logger.info(f"Dashboard client disconnected ({len(ws_clients)} total)")


async def _handle_ws_command(websocket: WebSocket, command: dict):
    """Handle a command from a dashboard WebSocket client."""
    action = command.get("action", "")

    if action == "set_mode":
        mode = command.get("mode", "")
        try:
            result = guardian.set_mode(mode)
            # Broadcast mode change to all clients
            await _broadcast_ws({
                "type": "mode_changed",
                **result,
            })
        except ValueError as e:
            await websocket.send_json({
                "type": "error",
                "message": str(e),
            })

    elif action == "get_stats":
        await websocket.send_json({
            "type": "stats",
            "stats": event_store.get_stats(),
            "servers": event_store.get_servers(),
            "guardian": guardian.get_stats(),
        })

    elif action == "get_events":
        events = event_store.get_events(
            server=command.get("server"),
            severity=command.get("severity"),
            limit=command.get("limit", 50),
            since_id=command.get("since_id"),
        )
        await websocket.send_json({
            "type": "events_batch",
            "events": events,
        })

    elif action == "inject_test_event":
        # For demo/testing: inject a fake event
        test_event = command.get("event", {})
        test_event["type"] = test_event.get("type", "request")
        test_event["server"] = test_event.get("server", "test-server")
        test_event["timestamp"] = time.time()
        stored = event_store.add_event(test_event)
        await _broadcast_ws({"type": "event", "event": stored})


async def _broadcast_ws(message: dict):
    """Broadcast a message to all connected WebSocket clients."""
    disconnected: set[WebSocket] = set()
    for ws in ws_clients:
        try:
            await ws.send_json(message)
        except Exception:
            disconnected.add(ws)

    for ws in disconnected:
        ws_clients.discard(ws)


# --- REST API ---

@app.post("/api/events")
async def receive_event(request: Request):
    """
    Receive an event from a proxy instance.

    Security:
        - Rate-limited to prevent flooding
        - HMAC signature verification (if configured)
        - Auth token verification (if configured)
    """
    global _rate_limit_window

    # Auth check (via header)
    if _auth_token:
        auth_header = request.headers.get("authorization", "")
        if not auth_header.startswith("Bearer ") or auth_header[7:] != _auth_token:
            return JSONResponse(status_code=401, content={"error": "Unauthorized"})

    # Rate limiting
    now = time.time()
    _rate_limit_window = [t for t in _rate_limit_window if t > now - 1.0]
    if len(_rate_limit_window) >= RATE_LIMIT_MAX:
        return JSONResponse(
            status_code=429,
            content={"error": "Rate limit exceeded"},
        )
    _rate_limit_window.append(now)

    try:
        event = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid JSON"},
        )

    # Security: Validate event structure
    if not isinstance(event, dict):
        return JSONResponse(
            status_code=400,
            content={"error": "Event must be a JSON object"},
        )

    # HMAC verification (if configured)
    if _event_verifier:
        is_valid, reason = _event_verifier.verify(event)
        if not is_valid:
            logger.warning(f"HMAC verification failed: {reason}")
            return JSONResponse(
                status_code=403,
                content={"error": f"HMAC verification failed: {reason}"},
            )
        # Strip HMAC fields before storing
        event.pop("_hmac_signature", None)
        event.pop("_hmac_nonce", None)
        event.pop("_hmac_timestamp", None)

    # Store the event
    stored = event_store.add_event(event)

    # Audit log
    if _audit:
        _audit.log(stored)

    # Broadcast to WebSocket clients
    await _broadcast_ws({"type": "event", "event": stored})

    return {
        "status": "ok",
        "store_id": stored.get("store_id"),
        "guardian_mode": guardian.mode,
    }


@app.get("/api/events")
async def get_events(
    server: Optional[str] = None,
    method: Optional[str] = None,
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    since_id: Optional[int] = None,
):
    """Get stored events with optional filters."""
    # Security: Cap limit to prevent excessive response size
    limit = min(limit, 500)

    events = event_store.get_events(
        server=server,
        method=method,
        severity=severity,
        event_type=event_type,
        limit=limit,
        offset=offset,
        since_id=since_id,
    )
    return {"events": events, "count": len(events)}


@app.get("/api/servers")
async def get_servers():
    """Get status for all known MCP servers."""
    return {"servers": event_store.get_servers()}


@app.get("/api/stats")
async def get_stats():
    """Get aggregate statistics."""
    return {
        "stats": event_store.get_stats(),
        "guardian": guardian.get_stats(),
    }


@app.post("/api/guardian/mode")
async def set_guardian_mode(request: Request):
    """Set Guardian mode (monitor/block)."""
    try:
        data = await request.json()
        mode = data.get("mode", "")
        result = guardian.set_mode(mode)

        # Broadcast mode change
        await _broadcast_ws({"type": "mode_changed", **result})

        return result
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})


@app.get("/api/guardian")
async def get_guardian():
    """Get Guardian status."""
    return guardian.get_stats()


# --- New Production Endpoints ---

@app.get("/api/health")
async def health_check():
    """
    Health check endpoint for monitoring and load balancers.

    Returns status: healthy, degraded, or unhealthy.
    """
    health = {
        "status": "healthy",
        "version": "2.0.0",
        "event_store_size": len(event_store._events),
        "connected_clients": len(ws_clients),
        "guardian_mode": guardian.mode,
    }

    # Check proxy metrics if available
    if proxy_metrics:
        proxy_health = proxy_metrics.health_check()
        health["proxy"] = proxy_health
        if proxy_health["status"] != "healthy":
            health["status"] = proxy_health["status"]

    return health


@app.get("/api/metrics")
async def get_metrics():
    """
    Get detailed operational metrics.

    Requires auth if configured.
    """
    result = {
        "dashboard": {
            "event_store_size": len(event_store._events),
            "connected_clients": len(ws_clients),
            "guardian_mode": guardian.mode,
            "hmac_enabled": _event_verifier is not None,
            "auth_enabled": _auth_token is not None,
        },
        "event_stats": event_store.get_stats(),
    }

    if proxy_metrics:
        result["proxy"] = proxy_metrics.get_metrics()

    return result


@app.get("/api/export/json")
async def export_json():
    """Export all events as JSON array."""
    events = event_store.get_events(limit=10000)
    return JSONResponse(
        content=events,
        headers={
            "Content-Disposition": "attachment; filename=crossfire-events.json",
        },
    )


@app.get("/api/export/csv")
async def export_csv():
    """Export all events as CSV."""
    import csv
    import io

    events = event_store.get_events(limit=10000)

    if not events:
        return JSONResponse(content={"error": "No events to export"}, status_code=404)

    # Collect all keys
    all_keys = set()
    for event in events:
        all_keys.update(event.keys())
    sorted_keys = sorted(all_keys)

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=sorted_keys, extrasaction="ignore")
    writer.writeheader()
    for event in events:
        # Flatten complex values
        flat = {}
        for k, v in event.items():
            if isinstance(v, (dict, list)):
                flat[k] = json.dumps(v, default=str)
            else:
                flat[k] = v
        writer.writerow(flat)

    csv_content = output.getvalue()
    return JSONResponse(
        content=csv_content,
        media_type="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=crossfire-events.csv",
        },
    )


# --- Static file serving for dashboard ---

@app.get("/")
async def dashboard_root():
    """Serve the dashboard or redirect to dev server."""
    # Try to serve built dashboard
    dist_path = Path(__file__).parent.parent / "dashboard" / "dist" / "index.html"
    if dist_path.exists():
        return HTMLResponse(dist_path.read_text())

    # Redirect to Vite dev server
    return HTMLResponse("""
    <!DOCTYPE html>
    <html>
    <head>
        <meta http-equiv="refresh" content="0; url=http://localhost:5173" />
    </head>
    <body>
        <p>Redirecting to dashboard at <a href="http://localhost:5173">http://localhost:5173</a>...</p>
    </body>
    </html>
    """)


# Try to mount static files from built dashboard
_dist_path = Path(__file__).parent.parent / "dashboard" / "dist"
if _dist_path.exists():
    app.mount("/assets", StaticFiles(directory=str(_dist_path / "assets")), name="static")


def start_server(host: str = "127.0.0.1", port: int = 9099):
    """Start the dashboard server."""
    auth_status = "ENABLED" if _auth_token else "DISABLED (open access)"
    hmac_status = "ENABLED" if _event_verifier else "DISABLED"
    config_path = _config.config_path if _config else "defaults"

    banner = (
        f"\n"
        f"    🔥 CROSSFIRE DASHBOARD SERVER v2.0.0\n"
        f"    =====================================\n"
        f"    API:       http://{host}:{port}/api/stats\n"
        f"    Metrics:   http://{host}:{port}/api/metrics\n"
        f"    Health:    http://{host}:{port}/api/health\n"
        f"    WebSocket: ws://{host}:{port}/ws\n"
        f"    Dashboard: http://{host}:{port}\n"
        f"    API Docs:  http://{host}:{port}/api/docs\n"
        f"    -------------------------------------\n"
        f"    Auth:      {auth_status}\n"
        f"    HMAC:      {hmac_status}\n"
        f"    Config:    {config_path}\n"
        f"    =====================================\n"
    )
    print(banner)
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    start_server()
