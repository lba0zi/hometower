import { clampPercent, level } from "../format";

const RING_R = 20;
const RING_C = 2 * Math.PI * RING_R;
const RING_SIZE = 56;

interface RingProps {
  percent: number;
  label: string;
}

/** CapacityRing is a pure SVG ring: the arc is a geometry attribute, never a style. */
export function CapacityRing({ percent, label }: RingProps) {
  const value = clampPercent(percent);
  const tone = level(value);
  const dash = (value / 100) * RING_C;
  return (
    <svg className="ring" viewBox={`0 0 ${RING_SIZE} ${RING_SIZE}`} role="img" aria-label={label}>
      <circle className="ring-track" cx={RING_SIZE / 2} cy={RING_SIZE / 2} r={RING_R} />
      <circle
        className={`ring-fill ${tone}`}
        cx={RING_SIZE / 2}
        cy={RING_SIZE / 2}
        r={RING_R}
        strokeDasharray={`${dash.toFixed(2)} ${RING_C.toFixed(2)}`}
        transform={`rotate(-90 ${RING_SIZE / 2} ${RING_SIZE / 2})`}
      />
      <text className="ring-text" x={RING_SIZE / 2} y={RING_SIZE / 2}>
        {Math.round(value)}%
      </text>
    </svg>
  );
}

interface BarProps {
  percent: number;
  label: string;
}

/** CapacityBar is a pure SVG bar: the width is a geometry attribute. */
export function CapacityBar({ percent, label }: BarProps) {
  const value = clampPercent(percent);
  const tone = level(value);
  return (
    <svg className="bar" viewBox="0 0 100 6" preserveAspectRatio="none" role="img" aria-label={label}>
      <rect className="bar-track" x={0} y={0} width={100} height={6} rx={3} />
      <rect className={`bar-fill ${tone}`} x={0} y={0} width={value} height={6} rx={3} />
    </svg>
  );
}
