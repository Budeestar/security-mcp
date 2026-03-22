import { useState, useCallback } from 'react';
import { useWebSocket, CrossfireEvent } from './hooks/useWebSocket';
import { FlowGraph } from './components/FlowGraph';
import { TrafficLog } from './components/TrafficLog';
import { ThreatDetail } from './components/ThreatDetail';
import { GuardianToggle } from './components/GuardianToggle';
import { ServerHealth } from './components/ServerHealth';

function App() {
  const { state, setGuardianMode, injectTestEvent } = useWebSocket();
  const [selectedEvent, setSelectedEvent] = useState<CrossfireEvent | null>(null);

  const handleEventClick = useCallback((event: CrossfireEvent) => {
    if (event.threats?.length || event.tool_poisoning?.length || event.sensitive_data_in_response?.length || event.gemini_analysis) {
      setSelectedEvent(event);
    }
  }, []);

  const threatLevel = getThreatLevel(state.stats.total_threats, state.stats.total_calls);

  return (
    <>
      {/* ═══ HEADER ═══ */}
      <header className="header">
        <div className="header-left">
          <div className="logo">
            <span className="logo-icon">🔥</span>
            <span className="logo-text">CROSSFIRE</span>
          </div>
          <div className="header-stats">
            <div className="header-stat">
              <span>🖥️</span>
              <span className="stat-value">{state.stats.active_servers}</span>
              <span>servers</span>
            </div>
            <div className="header-stat">
              <span>🔧</span>
              <span className="stat-value">{state.stats.total_calls}</span>
              <span>calls</span>
            </div>
            <div className="header-stat threats">
              <span>⚠️</span>
              <span className="stat-value">{state.stats.total_threats}</span>
              <span>threats</span>
            </div>
          </div>
        </div>

        <div className="header-right">
          <div className="threat-level">
            <span>📊 Threat:</span>
            <div className="threat-bar">
              {[0, 1, 2, 3, 4].map(i => (
                <div
                  key={i}
                  className={`threat-bar-segment ${i < threatLevel.level
                      ? `active ${i < 2 ? 'low' : i < 4 ? 'medium' : 'high'}`
                      : ''
                    }`}
                />
              ))}
            </div>
            <span>{threatLevel.label}</span>
          </div>

          <GuardianToggle
            mode={state.guardian.mode}
            onToggle={setGuardianMode}
          />

          <div className="connection-status">
            <div className={`connection-dot ${state.connected ? 'connected' : ''}`} />
            <span>{state.connected ? 'LIVE' : 'OFFLINE'}</span>
          </div>
        </div>
      </header>

      {/* ═══ MAIN LAYOUT ═══ */}
      <main className="main-layout">
        {/* Left Panel: Flow Graph + Server Health */}
        <div className="left-panel">
          <div className="panel-header">📡 Live Flow</div>
          <div className="flow-container">
            <FlowGraph
              servers={state.servers}
              events={state.events}
            />
          </div>

          <div className="panel-header">🖥️ Server Health</div>
          <div className="server-health-section">
            <ServerHealth
              servers={state.servers}
              injectTestEvent={injectTestEvent}
            />
          </div>
        </div>

        {/* Right Panel: Traffic Log + Threat Detail */}
        <div className="right-panel">
          <div className="panel-header">
            📋 Intercepted Traffic
            {state.events.length > 0 && (
              <span style={{ float: 'right', color: 'var(--text-muted)' }}>
                {state.events.length} events
              </span>
            )}
          </div>
          <TrafficLog
            events={state.events}
            onEventClick={handleEventClick}
            selectedEventId={selectedEvent?.store_id}
          />

          {selectedEvent && (
            <ThreatDetail
              event={selectedEvent}
              onClose={() => setSelectedEvent(null)}
            />
          )}
        </div>
      </main>
    </>
  );
}

function getThreatLevel(threats: number, calls: number): { level: number; label: string } {
  if (calls === 0) return { level: 0, label: 'NONE' };
  const ratio = threats / Math.max(calls, 1);
  if (ratio > 0.3) return { level: 5, label: 'CRIT' };
  if (ratio > 0.15) return { level: 4, label: 'HIGH' };
  if (ratio > 0.05) return { level: 3, label: 'MED' };
  if (threats > 0) return { level: 2, label: 'LOW' };
  return { level: 1, label: 'CLEAN' };
}

export default App;
