/**
 * Guardian Toggle — MONITOR / BLOCK mode switch.
 */

interface GuardianToggleProps {
    mode: string;
    onToggle: (newMode: string) => void;
}

export function GuardianToggle({ mode, onToggle }: GuardianToggleProps) {
    const isBlock = mode === 'block';

    const handleClick = () => {
        onToggle(isBlock ? 'monitor' : 'block');
    };

    return (
        <div
            className={`guardian-toggle ${isBlock ? 'block' : 'monitor'}`}
            onClick={handleClick}
            title={isBlock ? 'BLOCK mode: threats are actively blocked' : 'MONITOR mode: threats are logged only'}
        >
            <span>{isBlock ? '🛡️' : '👁️'}</span>
            <span className="guardian-label">
                {isBlock ? 'BLOCK' : 'MONITOR'}
            </span>
            <div className="guardian-switch">
                <div className="guardian-switch-knob" />
            </div>
        </div>
    );
}
