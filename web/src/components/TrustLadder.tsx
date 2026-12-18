import type { OnboardDevice } from "../types";
import { useT } from "../i18n";

const STAGES = ["register", "probe", "confirm", "install", "verify"] as const;

const W = 500;
const H = 28;
const Y = 14;
const X0 = 50;
const X1 = 450;

interface TrustLadderProps {
  device: OnboardDevice;
}

/** TrustLadder draws how far a device got through the takeover. The track and
 *  circles are inline SVG; the step labels live in a wrapping HTML grid so a
 *  long translation can never clip at the SVG viewBox. A stage is only marked
 *  done when the backend state proves it. */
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
  const ariaLabel = STAGES.map((stage) => t(`ld.stage.${stage}`)).join(" → ");

  return (
    <div className="ladder-wrap" role="group" aria-label={ariaLabel}>
      <svg className="ladder" viewBox={`0 0 ${W} ${H}`} aria-hidden="true" focusable="false">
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
          return <circle key={stage} className={cls} cx={x} cy={Y} r={7} />;
        })}
      </svg>
      <div className="ladder-labels">
        {STAGES.map((stage, index) => {
          const isDone = index < doneCount;
          const isCurrent = index === current && !isDone;
          return (
            <span key={stage} className={isDone || isCurrent ? "ladder-label on" : "ladder-label"}>
              {t(`ld.stage.${stage}`)}
            </span>
          );
        })}
      </div>
    </div>
  );
}
