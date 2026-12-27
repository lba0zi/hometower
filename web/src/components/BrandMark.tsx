import { useId } from "react";

// One set of vector masters for the monitor, the header, the manual
// and the small icon. The letter outlines don't depend on installed fonts.
const sigil =
  "M0 0H30V30H70V20H39V0H132V20H101V57H70V50H30V57H0ZM0 61H30V69H0ZM70 61H101V69H70ZM0 74H30V82H0ZM70 74H101V82H70Z";
const iconPath = "M0 0H30V30H70V21H39V0H132V21H101V82H70V51H30V82H0Z";
const O =
  "M16 0H52Q68 0 68 16V44Q68 60 52 60H16Q0 60 0 44V16Q0 0 16 0ZM21 15Q18 15 18 19V41Q18 45 21 45H47Q50 45 50 41V19Q50 15 47 15Z";
const E = "M0 0H60V14H18V23H56V36H18V46H60V60H0Z";
const type = [
  [0, "M0 0H18V22H46V0H64V60H46V37H18V60H0Z"],
  [70, O],
  [144, "M0 0H25L40 32 55 0H80V60H63V21L46 60H34L17 21V60H0Z"],
  [230, E],
  [296, "M0 0H62V15H40V60H22V15H0Z"],
  [364, O],
  [438, "M0 0H19L28 38 38 0H54L64 38 73 0H92L76 60H54L46 30 38 60H16Z"],
  [536, E],
  [
    602,
    "M0 0H52Q67 0 67 14V23Q67 34 56 36Q65 37 66 45L68 60H49L48 47Q48 42 42 42H18V60H0ZM18 14V28H45Q49 28 49 24V18Q49 14 45 14Z",
  ],
] as const;

export const meridians = Array.from({ length: 14 }, (_, i) => i);
export function meridian(i: number, phase: number) {
  // Each longitude is a half ellipse, projected orthographically.
  // Wrap the rear half to the opposite limb as the globe turns.
  const angle = (i * Math.PI) / meridians.length + phase;
  const u = Math.sin(angle - Math.PI * Math.floor(angle / Math.PI + 0.5));
  return "M0 -96 A" + Math.max(0.01, Math.abs(u) * 96).toFixed(2) + " 96 0 0 " + (u > 0 ? 1 : 0) + " 0 96";
}

function Dial({ light = false }: { light?: boolean }) {
  const id = "ht" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const phosphor = light ? "#005c35" : "#5aff81";
  const paper = light ? "#f3f1dc" : "#010402";
  const grid = light ? "#087342" : "#2fec60";
  return (
    <g>
      <defs>
        <linearGradient id={id + "face"} x1="0" y1="0" x2="0" y2="1">
          <stop stopColor={light ? "#027341" : "#b1ffc0"} />
          <stop offset=".46" stopColor={phosphor} />
          <stop offset="1" stopColor={light ? "#003522" : "#18d449"} />
        </linearGradient>
        <filter id={id + "bloom"} x="-30%" y="-40%" width="160%" height="180%">
          <feGaussianBlur stdDeviation="3.2" />
        </filter>
        <g id={id + "earth"} fill="none" stroke={grid} strokeWidth="1.12">
          <circle r="96" strokeWidth="2" />
          {meridians.map((i) => (
            <path key={i} className="ht-meridian" d={meridian(i, -1.48)} />
          ))}
          {Array.from({ length: 13 }, (_, i) => {
            const phi = ((i - 6) * Math.PI) / 14,
              r = 96 * Math.cos(phi);
            return <ellipse key={i} cy={94.52 * Math.sin(phi)} rx={r} ry={r * 0.175} />;
          })}
        </g>
        <path
          id={id + "orbit"}
          d="M-155 0A155 36 0 1 1 155 0A155 36 0 1 1-155 0"
          fill="none"
          stroke={phosphor}
          strokeWidth="2.9"
        />
        <path id={id + "letter"} d={sigil} transform="translate(90 59) skewX(-14) scale(1.27)" />
      </defs>
      <g transform="translate(160 110) rotate(-16)">
        <circle r="96" fill={paper} />
        {!light && <use href={"#" + id + "earth"} opacity=".47" filter={"url(#" + id + "bloom)"} />}
        <use href={"#" + id + "earth"} opacity=".86" />
        <use href={"#" + id + "orbit"} />
      </g>
      {!light && (
        <use href={"#" + id + "letter"} fill={phosphor} opacity=".72" filter={"url(#" + id + "bloom)"} />
      )}
      <use
        href={"#" + id + "letter"}
        stroke={paper}
        strokeLinejoin="round"
        strokeWidth="7"
        fill={paper}
        transform="translate(-2 2)"
      />
      <use href={"#" + id + "letter"} fill={light ? "#193825" : "#0a802a"} transform="translate(-2.4 2.8)" />
      <use href={"#" + id + "letter"} fill={"url(#" + id + "face)"} />
      <g transform="translate(160 110) rotate(-16)">
        <path d="M-155 0A155 36 0 0 0 155 0" stroke={paper} strokeWidth="6.5" fill="none" />
        <path d="M-155 0A155 36 0 0 0 155 0" stroke={phosphor} strokeWidth="3.1" fill="none" />
        <g className="ht-satellite" transform="translate(144 -13.32)">
          {!light && <circle r="13" fill="#ff6b18" opacity=".75" filter={"url(#" + id + "bloom)"} />}
          <circle r="10" fill="#ff681e" stroke={paper} strokeWidth="2.7" />
        </g>
      </g>
    </g>
  );
}

function Alloy({ light = false, flat = false }: { light?: boolean; flat?: boolean }) {
  const id = "chrome" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const bands = light
    ? ["#37493c", "#21322b", "#586356", "#072617", "#173828", "#061c11", "#3a5144"]
    : ["#fffef2", "#a5b9b0", "#e3eeee", "#596861", "#f2efe1", "#afbbb5", "#fffcf0"];
  return (
    <g transform="translate(17 3) skewX(-13)">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
          {[0, 0.27, 0.465, 0.49, 0.55, 0.84, 1].map((p, i) => (
            <stop key={p} offset={p} stopColor={bands[i]} />
          ))}
        </linearGradient>
        <g id={id + "letters"} fillRule="evenodd">
          {type.map(([x, d]) => (
            <path key={x} d={d} transform={"translate(" + x + " 0)"} />
          ))}
        </g>
      </defs>
      {!flat && (
        <use href={"#" + id + "letters"} transform="translate(-1 3)" fill={light ? "#99a295" : "#4a6755"} />
      )}
      <use
        href={"#" + id + "letters"}
        fill={flat ? "currentColor" : "url(#" + id + ")"}
        stroke={flat ? "none" : light ? "#263e31" : "#eff8eb"}
        strokeWidth="1.05"
      />
    </g>
  );
}

export function Wordmark() {
  return (
    <svg viewBox="0 0 694 68" className="ht-word" aria-hidden="true" focusable="false">
      <Alloy flat />
    </svg>
  );
}

export function StationID({
  light = false,
  poster = false,
  mark = false,
}: {
  light?: boolean;
  poster?: boolean;
  mark?: boolean;
}) {
  const key = "screen" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const paper = light ? "#f3f1dc" : "#000";
  if (mark)
    return (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 220" role="img" aria-label="HomeTower">
        <Dial light={light} />
      </svg>
    );
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      className="ht-station"
      viewBox={poster ? "0 0 800 1000" : "0 0 720 520"}
      role="img"
      aria-label="HomeTower — Home Network Systems"
    >
      <defs>
        <pattern id={key} patternUnits="userSpaceOnUse" width="4" height="4">
          <rect y="3" width="4" height="1" fill="#000" opacity={light ? ".05" : ".21"} />
        </pattern>
      </defs>
      {poster && <rect width="800" height="1000" fill={paper} />}
      <g transform={poster ? "translate(70 252) scale(.916667)" : "translate(0 0)"}>
        <g transform="translate(96 -4) scale(1.65)">
          <Dial light={light} />
        </g>
        <g transform="translate(17 383) scale(.99)">
          <Alloy light={light} />
        </g>
        <text
          x="364"
          y="494"
          textAnchor="middle"
          fontFamily="Arial,Helvetica,sans-serif"
          fontSize="18"
          fontWeight="700"
          letterSpacing="6.5"
          fill={light ? "#15432b" : "#d4e2d3"}
        >
          HOME NETWORK SYSTEMS
        </text>
        <rect width="720" height="520" fill={"url(#" + key + ")"} />
      </g>
    </svg>
  );
}

export default function BrandMark({ icon = false }: { icon?: boolean }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      className="brand-mark"
      viewBox={icon ? "0 -25 162 162" : "0 0 162 112"}
      aria-hidden="true"
      focusable="false"
      fill={icon ? "#61ff81" : "currentColor"}
    >
      {icon && <rect x="0" y="-25" width="162" height="162" fill="#030704" />}
      <path d={icon ? iconPath : sigil} transform="translate(26 14) skewX(-14)" />
      <circle cx="137" cy="83" r="14" fill="#ff681e" />
    </svg>
  );
}
