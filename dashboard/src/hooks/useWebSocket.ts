/**
 * WebSocket hook — real-time event streaming from Crossfire dashboard server.
 * 
 * Handles connection, reconnection, and message dispatching.
 */

import { useEffect, useRef, useCallback, useState } from 'react';

export interface CrossfireEvent {
    store_id?: number;
    event_id?: number;
    type: string;
    direction?: string;
    server?: string;
    method?: string;
    request_method?: string;
    params?: Record<string, any>;
    timestamp?: string;
    id?: number | string;
    threats?: Threat[];
    severity?: string;
    threat_count?: number;
    tools_discovered?: string[];
    tool_poisoning?: any[];
    sensitive_data_in_response?: any[];
    gemini_analysis?: GeminiResult;
    command?: string;
    mode?: string;
}

export interface Threat {
    type: string;
    severity: string;
    detail?: string;
    pattern?: string;
    description?: string;
    chain_steps?: any[];
    chain_name?: string;
    injection_type?: string;
    explanation?: string;
    matched_text?: string;
    tool_name?: string;
    data_type?: string;
}

export interface GeminiResult {
    is_threat: boolean;
    confidence: number;
    pattern: string | null;
    explanation: string;
    source: string;
}

export interface ServerInfo {
    name: string;
    tool_count: number;
    threat_count: number;
    total_calls: number;
    tools: string[];
    status: string;
    first_seen: number;
    last_seen: number;
}

export interface GuardianState {
    mode: string;
    blocked_count: number;
    allowed_count: number;
}

export interface DashboardState {
    connected: boolean;
    events: CrossfireEvent[];
    servers: ServerInfo[];
    guardian: GuardianState;
    stats: {
        total_events: number;
        total_calls: number;
        total_threats: number;
        active_servers: number;
    };
}

const WS_URL = 'ws://127.0.0.1:9099/ws';
const MAX_EVENTS = 500;
const RECONNECT_DELAY = 2000;

export function useWebSocket(): {
    state: DashboardState;
    sendCommand: (command: Record<string, any>) => void;
    setGuardianMode: (mode: string) => void;
    injectTestEvent: (event: Partial<CrossfireEvent>) => void;
} {
    const wsRef = useRef<WebSocket | null>(null);
    const reconnectTimerRef = useRef<number>();

    const [state, setState] = useState<DashboardState>({
        connected: false,
        events: [],
        servers: [],
        guardian: { mode: 'monitor', blocked_count: 0, allowed_count: 0 },
        stats: { total_events: 0, total_calls: 0, total_threats: 0, active_servers: 0 },
    });

    const connect = useCallback(() => {
        try {
            const ws = new WebSocket(WS_URL);
            wsRef.current = ws;

            ws.onopen = () => {
                setState(prev => ({ ...prev, connected: true }));
                console.log('[Crossfire] WebSocket connected');
            };

            ws.onclose = () => {
                setState(prev => ({ ...prev, connected: false }));
                console.log('[Crossfire] WebSocket disconnected, reconnecting...');
                reconnectTimerRef.current = window.setTimeout(connect, RECONNECT_DELAY);
            };

            ws.onerror = () => {
                ws.close();
            };

            ws.onmessage = (msg) => {
                try {
                    const data = JSON.parse(msg.data);
                    handleMessage(data);
                } catch (e) {
                    console.error('[Crossfire] Failed to parse message:', e);
                }
            };
        } catch {
            reconnectTimerRef.current = window.setTimeout(connect, RECONNECT_DELAY);
        }
    }, []);

    const handleMessage = useCallback((data: any) => {
        switch (data.type) {
            case 'init':
                setState(prev => ({
                    ...prev,
                    events: (data.recent_events || []).reverse(),
                    servers: data.servers || [],
                    guardian: data.guardian || prev.guardian,
                    stats: data.stats || prev.stats,
                }));
                break;

            case 'event':
                setState(prev => {
                    const newEvents = [...prev.events, data.event].slice(-MAX_EVENTS);
                    // Update server info from event
                    const updatedServers = updateServersFromEvent(prev.servers, data.event);
                    return {
                        ...prev,
                        events: newEvents,
                        servers: updatedServers,
                        stats: {
                            ...prev.stats,
                            total_events: prev.stats.total_events + 1,
                            total_calls: data.event.type === 'request' ? prev.stats.total_calls + 1 : prev.stats.total_calls,
                            total_threats: prev.stats.total_threats + (data.event.threats?.length || 0),
                            active_servers: updatedServers.length,
                        },
                    };
                });
                break;

            case 'mode_changed':
                setState(prev => ({
                    ...prev,
                    guardian: {
                        mode: data.mode,
                        blocked_count: data.blocked_count || prev.guardian.blocked_count,
                        allowed_count: data.allowed_count || prev.guardian.allowed_count,
                    },
                }));
                break;

            case 'stats':
                setState(prev => ({
                    ...prev,
                    stats: data.stats || prev.stats,
                    servers: data.servers || prev.servers,
                    guardian: data.guardian || prev.guardian,
                }));
                break;

            case 'events_batch':
                setState(prev => ({
                    ...prev,
                    events: [...(data.events || []).reverse(), ...prev.events].slice(-MAX_EVENTS),
                }));
                break;
        }
    }, []);

    useEffect(() => {
        connect();
        return () => {
            if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
            if (wsRef.current) wsRef.current.close();
        };
    }, [connect]);

    const sendCommand = useCallback((command: Record<string, any>) => {
        if (wsRef.current?.readyState === WebSocket.OPEN) {
            wsRef.current.send(JSON.stringify(command));
        }
    }, []);

    const setGuardianMode = useCallback((mode: string) => {
        sendCommand({ action: 'set_mode', mode });
    }, [sendCommand]);

    const injectTestEvent = useCallback((event: Partial<CrossfireEvent>) => {
        sendCommand({ action: 'inject_test_event', event });
    }, [sendCommand]);

    return { state, sendCommand, setGuardianMode, injectTestEvent };
}

function updateServersFromEvent(servers: ServerInfo[], event: CrossfireEvent): ServerInfo[] {
    if (!event.server) return servers;

    const existing = servers.find(s => s.name === event.server);
    if (existing) {
        return servers.map(s => {
            if (s.name !== event.server) return s;
            return {
                ...s,
                last_seen: Date.now() / 1000,
                total_calls: event.type === 'request' ? s.total_calls + 1 : s.total_calls,
                threat_count: s.threat_count + (event.threats?.length || 0),
                tools: event.tools_discovered || s.tools,
                tool_count: event.tools_discovered?.length || s.tool_count,
                status: event.tool_poisoning
                    ? 'compromised'
                    : event.threats?.length
                        ? 'suspicious'
                        : s.status,
            };
        });
    }

    // New server
    return [
        ...servers,
        {
            name: event.server,
            tool_count: event.tools_discovered?.length || 0,
            threat_count: event.threats?.length || 0,
            total_calls: event.type === 'request' ? 1 : 0,
            tools: event.tools_discovered || [],
            status: event.tool_poisoning ? 'compromised' : event.threats?.length ? 'suspicious' : 'active',
            first_seen: Date.now() / 1000,
            last_seen: Date.now() / 1000,
        },
    ];
}
