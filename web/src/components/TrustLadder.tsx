import type { OnboardDevice } from "../types";
import { useT } from "../i18n";

const STAGES = ["register", "probe", "confirm", "install", "verify"] as const;

const W = 320;
const H = 60;
const Y = 18;
const X0 = 24;
const X1 = 296;

interface TrustLadderProps {
  device: OnboardDevice;
}

/** TrustLadder draws how far a device got through the takeover, as pure SVG.
 *  A stage is only marked done when the backend state proves it. */
export default function TrustLadder({ device }: TrustLadderProps) {
  const t = useT();
  const halted = device.adoption === "revoked" || device.adoption === "unsupported";

  const done = [
    true,
    (device.observedFingerprint ?? "") !== "",
    (device.hostKeyFingerprint ?? "") !== "",
    device.adoption === "managed",
    device.adoption === "managed",
  ];
  const doneCount = done.filter(Boolean).length;
  const step = (X1 - X0) / (STAGES.length - 1);
  const fillX = X0 + step * Math.max(0, doneCount - 1);
  const current = Math.min(doneCount, STAGES.length - 1);

  return (
    <svg
      className="ladder"
      viewBox={`0 0 ${W} ${H}`}
      role="img"
      aria-label={STAGES.map((stage) => t(`ld.stage.${stage}`)).join(" → ")}
    >
      <line className="ladder-track" x1={X0} y1={Y} x2={X1} y2={Y} />
      {doneCount > 1 && (
        <line className={halted ? "ladder-fill stop" : "ladder-fill"} x1={X0} y1={Y} x2={fillX} y2={Y} />
      )}
      {STAGES.map((stage, index) => {
        const x = X0 + step * index;
        const isDone = index < doneCount;
        const isCurrent = index === current && !isDone;
        const cls = isDone
          ? "ladder-node done"
          : halted && index === current
            ? "ladder-node stop"
            : isCurrent
              ? "ladder-node on"
              : "ladder-node";
        return (
          <g key={stage}>
            <circle className={cls} cx={x} cy={Y} r={7} />
            <text className={isDone || isCurrent ? "ladder-text on" : "ladder-text"} x={x} y={Y + 26}>
              {t(`ld.stage.${stage}`)}
            </text>
          </g>
        );
      })}
    </svg>
  );
}
