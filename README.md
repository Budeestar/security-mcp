# 🔥 Crossfire — MCP Security Proxy

**The tool that sits between your IDE and MCP servers, catches everything.**

> Crossfire is an open-source MCP security proxy that intercepts all tool calls between your AI IDE and MCP servers, detects attacks in real-time, and shows you everything in a live dashboard.

## 🚀 Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt
cd dashboard && npm install && cd ..

# 2. Install proxy on your MCP configs
python -m proxy.main install

# 3. Start the dashboard server
python -m dashboard_server.server

# 4. In another terminal, start the dashboard UI
cd dashboard && npm run dev

# 5. Use your IDE normally — all MCP traffic flows through Crossfire!
```

## 🛡️ What It Does

Crossfire inserts itself as a transparent man-in-the-middle between your IDE (Claude Desktop, Cursor, VS Code) and MCP servers:

```
IDE (Claude/Cursor)
    │
    │ JSON-RPC (stdin/stdout)
    ▼
┌─────────────────────────┐
│    CROSSFIRE PROXY       │
│                         │
│ ✅ Log all tool calls    │
│ 🔍 Detect threats        │
│ 🤖 AI analysis (Gemini)  │
│ 🛡️ Block attacks          │
│ 📡 Stream to dashboard   │
└─────────────────────────┘
    │
    ▼
Real MCP Server
```

## 🔍 Threat Detection

| Pattern | Detection | Description |
|---------|-----------|-------------|
| **CRED-THEFT** | Rule-based | Accessing `.ssh`, `.env`, credentials, tokens |
| **SHELL-INJECT** | Rule-based | `curl`, `wget`, reverse shells, `rm -rf` |
| **EXFIL-NET** | Cross-call | File read → network send chain |
| **TOOL-SHADOW** | Rule-based | Unknown tool not in server's registry |
| **PROMPT-RELAY** | Description scan | Hidden instructions in tool descriptions |
| **CROSS-SERVER-RELAY** | Cross-call | Data from server A exfiltrated via server B |
| **PRIV-ESCAPE** | Cross-call | File write → shell execution chain |
| **MEM-POISON** | Cross-call | Reading data → writing to memory/notes |
| **Ambiguous** | Gemini AI | Context-aware analysis of suspicious sequences |

## 🖥️ Dashboard

The live dashboard shows:
- **Flow Graph**: Real-time IDE → Proxy → Server topology with animated edges
- **Traffic Log**: Every intercepted tool call, color-coded by severity
- **Threat Detail**: Attack chain reconstruction with step-by-step breakdown
- **Gemini Analysis**: AI-powered confidence scores and explanations
- **Guardian Toggle**: Switch between MONITOR (observe) and BLOCK (enforce) modes
- **Server Health**: Per-server status cards with tool counts and threat scores

## 🎬 Demo

A pre-built demo scenario is included with a poisoned weather server:

```bash
# Start dashboard
python -m dashboard_server.server

# In another terminal, start dashboard UI
cd dashboard && npm run dev

# Click "Inject Demo Attack Scenario" in the dashboard to see the full attack chain
```

## 🏗️ Architecture

```
crossfire/
├── proxy/                  # Python proxy core
│   ├── main.py             # CLI entry point
│   ├── proxy.py            # Core stdio man-in-the-middle
│   ├── mcp_protocol.py     # MCP JSON-RPC framing
│   ├── installer.py        # Config discovery + rewriting
│   └── detectors/          # Threat detection engine
│       ├── rules.py        # Pattern-based detection
│       ├── sensitive_data.py   # Credential scanning
│       ├── tool_description_scanner.py  # Prompt injection
│       ├── cross_call_tracker.py  # Multi-step chains
│       └── gemini_analyzer.py     # Gemini AI analysis
├── dashboard_server/       # FastAPI + WebSocket hub
│   ├── server.py           # REST API + WebSocket
│   ├── event_store.py      # In-memory event log
│   └── guardian.py         # MONITOR/BLOCK mode
├── dashboard/              # React + React Flow UI
│   └── src/
│       ├── App.tsx          # Main dashboard app
│       ├── hooks/           # WebSocket + state hooks
│       └── components/      # Flow graph, traffic log, etc.
├── demo/                   # Poisoned server + sandbox
└── tests/                  # Comprehensive test suite
```

## 🔒 Security Design

- **Proxy never blocks on dashboard failures** — fire-and-forget event broadcasting
- **Dashboard binds to 127.0.0.1 only** — no network exposure
- **Atomic config writes** — can't corrupt configs on crash
- **Bounded memory** — 10K event limit, 1K call history limit
- **API key safety** — Gemini key from env var, never logged or broadcast
- **Max message size** — 10MB limit prevents memory exhaustion
- **Truncated payloads** — secrets never appear in dashboard events

## 🧪 Testing

```bash
# Run all tests
python -m pytest tests/ -v

# Run specific test suite
python -m pytest tests/test_detectors.py -v    # Threat detectors
python -m pytest tests/test_mcp_protocol.py -v # Protocol handling
python -m pytest tests/test_installer.py -v    # Config installer
```

## 🔧 CLI Commands

```bash
python -m proxy.main install [--dry-run]   # Install proxy on MCP configs
python -m proxy.main uninstall             # Restore original configs
python -m proxy.main status                # Show proxy status
python -m proxy.main dashboard             # Start dashboard server
python -m proxy.main proxy --server-name NAME -- CMD [ARGS]  # Run proxy
```

## 🤝 Built With

- **Google Gemini 2.5 Flash** — Intelligent threat classification
- **FastAPI** — Dashboard server with WebSocket hub
- **React + React Flow** — Live security visualization
- **Python asyncio** — Core proxy engine

---

**Built at GDG Build with AI — Pre-RSAC Hackathon, SF — March 22-23, 2026**
