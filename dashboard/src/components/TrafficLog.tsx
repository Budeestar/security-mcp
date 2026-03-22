/**
 * Traffic Log — Real-time scrolling event list.
 *
 * Shows every intercepted tool call and response, color-coded by severity.
 */

import { useEffect, useRef } from 'react';
import type { CrossfireEvent } from '../hooks/useWebSocket';

interface TrafficLogProps {
    events: CrossfireEvent[];
    onEventClick: (event: CrossfireEvent) => void;
    selectedEventId?: number;
}

export function TrafficLog({ events, onEventClick, selectedEventId }: TrafficLogProps) {
    const scrollRef = useRef<HTMLDivElement>(null);
    const autoScrollRef = useRef(true);

    // Auto-scroll to bottom on new events
    useEffect(() => {
        if (autoScrollRef.current && scrollRef.current) {
            scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
        }
    }, [events.length]);

    // Detect if user has scrolled up (disable auto-scroll)
    const handleScroll = () => {
        if (!scrollRef.current) return;
        const { scrollTop, scrollHeight, clientHeight } = scrollRef.current;
        autoScrollRef.current = scrollHeight - scrollTop - clientHeight < 100;
    };

    if (events.length === 0) {
        return (
            <div className="traffic-log">
                <div className="empty-state">
                    <div className="empty-state-icon">🔍</div>
                    <div className="empty-state-title">Waiting for traffic...</div>
                    <div className="empty-state-text">
                        Crossfire is listening. Start using your IDE with MCP servers to see
                        intercepted traffic here in real-time.
                    </div>
                    <div className="empty-state-code">
                        python -m proxy.main install
                    </div>
                </div>
            </div>
        );
    }

    return (
        <div className="traffic-log" ref={scrollRef} onScroll={handleScroll}>
            {events.map((event, i) => (
                <LogEntry
                    key={event.store_id || i}
                    event={event}
                    onClick={() => onEventClick(event)}
                    selected={event.store_id === selectedEventId}
                />
            ))}
        </div>
    );
}

function LogEntry({
    event,
    onClick,
    selected,
}: {
    event: CrossfireEvent;
    onClick: () => void;
    selected: boolean;
}) {
    const severity = event.severity || (event.threats?.length ? 'critical' : '');
    const method = event.method || event.request_method || event.type;
    const hasThreat = !!(event.threats?.length || event.tool_poisoning?.length || event.sensitive_data_in_response?.length);

    const classNames = [
        'log-entry',
        selected ? 'selected' : '',
        severity === 'critical' ? 'threat-critical' : '',
        severity === 'high' ? 'threat-high' : '',
        severity === 'medium' ? 'threat-medium' : '',
    ].filter(Boolean).join(' ');

    const icon = getEventIcon(event);
    const timestamp = formatTimestamp(event.timestamp);

    return (
        <div className={classNames} onClick={onClick}>
            <span className="log-timestamp">{timestamp}</span>
            <span className="log-icon">{icon}</span>
            <div className="log-content">
                <div>
                    <span className="log-method">{method}</span>
                    {event.server && <span className="log-server">@{event.server}</span>}
                </div>

                {/* Tool call details */}
                {event.params?.name && (
                    <div className="log-detail">
                        tool: {event.params.name}
                        {event.params.arguments && typeof event.params.arguments === 'object' && (
                            <>
                                {' '}({Object.entries(event.params.arguments)
                                    .slice(0, 2)
                                    .map(([k, v]) => `${k}: ${truncate(String(v), 60)}`)
                                    .join(', ')})
                            </>
                        )}
                    </div>
                )}

                {/* Tools discovered */}
                {event.tools_discovered && (
                    <div className="log-detail">
                        Discovered {event.tools_discovered.length} tools: {event.tools_discovered.join(', ')}
                    </div>
                )}

                {/* Proxy started */}
                {event.type === 'proxy_started' && (
                    <div className="log-detail">
                        Proxy started in <strong style={{ color: event.mode === 'block' ? 'var(--color-critical)' : 'var(--color-clean)' }}>
                            {event.mode?.toUpperCase()}
                        </strong> mode
                        {event.command && <> — {truncate(event.command, 80)}</>}
                    </div>
                )}

                {/* Tags */}
                <div className="log-tags">
                    {!hasThreat && event.type === 'request' && (
                        <span className="log-tag clean">✅ Clean</span>
                    )}

                    {event.threats?.map((threat, j) => (
                        <span key={j} className={`log-tag ${threat.severity}`}>
                            {threat.severity === 'critical' ? '🔴' : threat.severity === 'high' ? '🟠' : '🔵'}{' '}
                            {threat.pattern || threat.type}
                        </span>
                    ))}

                    {event.tool_poisoning?.map((poison, j) => (
                        <span key={`p${j}`} className="log-tag critical">
                            💀 {poison.injection_type || 'POISONED'}
                        </span>
                    ))}

                    {event.sensitive_data_in_response?.map((sensitive, j) => (
                        <span key={`s${j}`} className="log-tag critical">
                            🔑 {sensitive.data_type}
                        </span>
                    ))}

                    {event.gemini_analysis && (
                        <span className="log-tag gemini">
                            🤖 Gemini: {Math.round(event.gemini_analysis.confidence * 100)}% —{' '}
                            {truncate(event.gemini_analysis.explanation, 40)}
                        </span>
                    )}
                </div>
            </div>
        </div>
    );
}

function getEventIcon(event: CrossfireEvent): string {
    if (event.type === 'proxy_started') return '🚀';
    if (event.tool_poisoning?.length) return '💀';
    if (event.threats?.length) return '🚨';
    if (event.sensitive_data_in_response?.length) return '🔑';
    if (event.type === 'response') return '📨';
    if (event.method === 'tools/call') return '🔧';
    if (event.method === 'tools/list') return '📋';
    if (event.method === 'initialize') return '🔌';
    return '📡';
}

function formatTimestamp(ts?: string | number): string {
    if (!ts) return '--:--';
    try {
        const date = typeof ts === 'string' ? new Date(ts) : new Date(ts * 1000);
        return date.toLocaleTimeString('en-US', {
            hour12: false,
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
        });
    } catch {
        return '--:--';
    }
}

function truncate(text: string, max: number): string {
    return text.length > max ? text.slice(0, max) + '…' : text;
}
