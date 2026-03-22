/**
 * Flow Graph — React Flow visualization of IDE → Proxy → Server topology.
 *
 * Shows live data flow with animated edges and threat-highlighted nodes.
 */

import { useMemo } from 'react';
import {
    ReactFlow,
    Background,
    BackgroundVariant,
    Position,
} from '@xyflow/react';
import type { Node, Edge } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { ServerInfo, CrossfireEvent } from '../hooks/useWebSocket';

interface FlowGraphProps {
    servers: ServerInfo[];
    events: CrossfireEvent[];
}

export function FlowGraph({ servers, events }: FlowGraphProps) {
    const { nodes, edges } = useMemo(() => {
        const n: Node[] = [];
        const e: Edge[] = [];

        // Determine which servers are active (recent events in last 5s)
        const now = Date.now() / 1000;
        const recentServers = new Set(
            events
                .filter(ev => ev.server && ev.timestamp)
                .filter(ev => {
                    const ts = typeof ev.timestamp === 'string' ? new Date(ev.timestamp).getTime() / 1000 : ev.timestamp;
                    return ts && (now - ts) < 5;
                })
                .map(ev => ev.server!)
        );

        // IDE Node
        n.push({
            id: 'ide',
            type: 'default',
            position: { x: 110, y: 20 },
            sourcePosition: Position.Bottom,
            targetPosition: Position.Top,
            data: {
                label: (
                    <div className="rf-node ide-node">
                        <span className="rf-node-icon">💻</span>
                        <span className="rf-node-label">IDE</span>
                        <span className="rf-node-subtitle">Claude / Cursor</span>
                    </div>
                ),
            },
            style: { background: 'transparent', border: 'none', padding: 0 },
        });

        // Proxy Node
        n.push({
            id: 'proxy',
            type: 'default',
            position: { x: 100, y: 120 },
            sourcePosition: Position.Bottom,
            targetPosition: Position.Top,
            data: {
                label: (
                    <div className="rf-node proxy-node">
                        <span className="rf-node-icon">🛡️</span>
                        <span className="rf-node-label">CROSSFIRE</span>
                        <span className="rf-node-subtitle">Security Proxy</span>
                    </div>
                ),
            },
            style: { background: 'transparent', border: 'none', padding: 0 },
        });

        // IDE → Proxy edge
        e.push({
            id: 'ide-proxy',
            source: 'ide',
            target: 'proxy',
            animated: true,
            style: { stroke: '#3b82f6', strokeWidth: 2 },
        });

        // Server Nodes
        const serverList = servers.length > 0 ? servers : [
            { name: 'waiting...', status: 'active', tool_count: 0, threat_count: 0 } as any,
        ];

        const cols = Math.min(serverList.length, 3);
        serverList.forEach((server, i) => {
            const col = i % cols;
            const row = Math.floor(i / cols);
            const x = 30 + col * 120;
            const y = 240 + row * 100;

            const isActive = recentServers.has(server.name);
            const statusClass = server.status === 'compromised'
                ? 'compromised'
                : server.status === 'suspicious'
                    ? 'suspicious'
                    : 'clean';

            n.push({
                id: `server-${server.name}`,
                type: 'default',
                position: { x, y },
                sourcePosition: Position.Top,
                targetPosition: Position.Top,
                data: {
                    label: (
                        <div className={`rf-node server-node ${statusClass}`}>
                            {isActive && (
                                <div className={`active-indicator ${server.threat_count > 0 ? 'threat' : 'clean'}`} />
                            )}
                            <span className="rf-node-icon">
                                {server.status === 'compromised' ? '🔴' : server.status === 'suspicious' ? '🟡' : '📦'}
                            </span>
                            <span className="rf-node-label">{server.name}</span>
                            <span className="rf-node-subtitle">
                                {server.tool_count} tools · {server.threat_count} threats
                            </span>
                        </div>
                    ),
                },
                style: { background: 'transparent', border: 'none', padding: 0 },
            });

            // Proxy → Server edge
            const hasThreat = server.threat_count > 0;
            e.push({
                id: `proxy-${server.name}`,
                source: 'proxy',
                target: `server-${server.name}`,
                animated: isActive,
                style: {
                    stroke: hasThreat ? '#ef4444' : '#10b981',
                    strokeWidth: isActive ? 2.5 : 1.5,
                },
            });
        });

        return { nodes: n, edges: e };
    }, [servers, events]);

    return (
        <ReactFlow
            nodes={nodes}
            edges={edges}
            fitView
            fitViewOptions={{ padding: 0.3 }}
            nodesDraggable={false}
            nodesConnectable={false}
            elementsSelectable={false}
            panOnDrag={false}
            zoomOnScroll={false}
            zoomOnPinch={false}
            zoomOnDoubleClick={false}
            proOptions={{ hideAttribution: true }}
        >
            <Background
                variant={BackgroundVariant.Dots}
                gap={20}
                size={1}
                color="rgba(148, 163, 184, 0.08)"
            />
        </ReactFlow>
    );
}
