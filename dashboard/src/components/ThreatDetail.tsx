/**
 * Threat Detail Panel — expandable attack chain view with step-by-step breakdown.
 */

import type { CrossfireEvent } from '../hooks/useWebSocket';

interface ThreatDetailProps {
    event: CrossfireEvent;
    onClose: () => void;
}

export function ThreatDetail({ event, onClose }: ThreatDetailProps) {
    const allThreats = [
        ...(event.threats || []),
        ...(event.tool_poisoning || []),
        ...(event.sensitive_data_in_response || []),
    ];

    if (allThreats.length === 0 && !event.gemini_analysis) {
        return null;
    }

    return (
        <div className="threat-detail-panel">
            <div className="threat-detail-header">
                <div className="threat-detail-title">
                    <span>🔴</span>
                    <span>
                        {allThreats.length > 0
                            ? `${allThreats.length} THREAT${allThreats.length !== 1 ? 'S' : ''} DETECTED`
                            : 'AI ANALYSIS'}
                    </span>
                </div>
                <button className="threat-detail-close" onClick={onClose}>
                    ✕
                </button>
            </div>

            <div className="threat-detail-body">
                {/* Attack chain steps */}
                {event.threats?.map((threat, i) => (
                    <div key={i} className="threat-chain-step">
                        <div className="threat-chain-num">{i + 1}</div>
                        <div className="threat-chain-content">
                            <strong style={{ color: severityColor(threat.severity) }}>
                                [{threat.severity?.toUpperCase()}] {threat.pattern || threat.type}
                            </strong>
                            <br />
                            {threat.detail || threat.description || threat.explanation || 'No details available'}
                            {threat.chain_steps && (
                                <div style={{ marginTop: 8 }}>
                                    {threat.chain_steps.map((step: any, j: number) => (
                                        <div key={j} style={{ marginLeft: 12, color: 'var(--text-secondary)' }}>
                                            Step {step.step}: <strong>{step.tool}</strong> @{step.server}
                                        </div>
                                    ))}
                                </div>
                            )}
                        </div>
                    </div>
                ))}

                {/* Tool poisoning details */}
                {event.tool_poisoning?.map((poison, i) => (
                    <div key={`p${i}`} className="threat-chain-step">
                        <div className="threat-chain-num">💀</div>
                        <div className="threat-chain-content">
                            <strong style={{ color: 'var(--color-critical)' }}>
                                PROMPT INJECTION: {poison.injection_type || poison.type}
                            </strong>
                            <br />
                            {poison.explanation || poison.detail}
                            {poison.matched_text && (
                                <div style={{
                                    marginTop: 6,
                                    padding: '4px 8px',
                                    background: 'var(--color-critical-dim)',
                                    borderRadius: 'var(--radius-sm)',
                                    fontSize: '11px',
                                    fontFamily: 'var(--font-mono)',
                                }}>
                                    Matched: "{poison.matched_text}"
                                </div>
                            )}
                            {poison.tool_name && (
                                <div style={{ marginTop: 4, color: 'var(--text-muted)' }}>
                                    Tool: <strong>{poison.tool_name}</strong>
                                </div>
                            )}
                        </div>
                    </div>
                ))}

                {/* Sensitive data exposure */}
                {event.sensitive_data_in_response?.map((sensitive, i) => (
                    <div key={`s${i}`} className="threat-chain-step">
                        <div className="threat-chain-num">🔑</div>
                        <div className="threat-chain-content">
                            <strong style={{ color: severityColor(sensitive.severity) }}>
                                SENSITIVE DATA EXPOSURE
                            </strong>
                            <br />
                            Type: <strong>{sensitive.data_type}</strong>
                            <br />
                            <span style={{ color: 'var(--text-muted)' }}>
                                Sensitive data was found in the tool response.
                                The actual values are NOT logged for security.
                            </span>
                        </div>
                    </div>
                ))}

                {/* Gemini analysis */}
                {event.gemini_analysis && (
                    <div className="gemini-analysis-badge" style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 4 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <span>🤖</span>
                            <strong>Gemini Analysis</strong>
                            <span style={{
                                padding: '1px 6px',
                                borderRadius: 3,
                                background: event.gemini_analysis.is_threat ? 'var(--color-critical-dim)' : 'var(--color-clean-dim)',
                                color: event.gemini_analysis.is_threat ? 'var(--color-critical)' : 'var(--color-clean)',
                                fontSize: 10,
                            }}>
                                {Math.round(event.gemini_analysis.confidence * 100)}% confidence
                            </span>
                        </div>
                        <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                            {event.gemini_analysis.explanation}
                        </div>
                        {event.gemini_analysis.pattern && (
                            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                Pattern: {event.gemini_analysis.pattern}
                            </div>
                        )}
                    </div>
                )}
            </div>
        </div>
    );
}

function severityColor(severity?: string): string {
    switch (severity) {
        case 'critical': return 'var(--color-critical)';
        case 'high': return 'var(--color-warning)';
        case 'medium': return 'var(--color-info)';
        default: return 'var(--text-primary)';
    }
}
