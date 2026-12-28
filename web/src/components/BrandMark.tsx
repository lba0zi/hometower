import { satellite, SIGNAL_HOME } from "../beacon/optics";
import { Glint, Phosphor } from "./Phosphor";
import { useId } from "react";

// One set of vector masters for the monitor, the header, the manual
// and the small icon. The letter outlines don't depend on installed fonts.
export const sigil =
  "M0 0H30V30H70V20H39V0H132V20H101V57H70V50H30V57H0ZM0 61H30V69H0ZM70 61H101V69H70ZM0 74H30V82H0ZM70 74H101V82H70Z";
const iconPath = "M0 0H30V30H70V21H39V0H132V21H101V82H70V51H30V82H0Z";
const O =
  "M16 0H52Q68 0 68 16V44Q68 60 52 60H16Q0 60 0 44V16Q0 0 16 0ZM21 15Q18 15 18 19V41Q18 45 21 45H47Q50 45 50 41V19Q50 15 47 15Z";
const E = "M0 0H60V14H18V23H56V36H18V46H60V60H0Z";
export const wordmarkPaths = [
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

// The long top rail and the two short feet run into the same vanishing
// direction. Break the tails into samples as they fade out of register.
function Wake({ ink }: { ink: string }) {
  return (
    <g fill={ink} aria-hidden="true">
      <path opacity=".34" d="M30 61h62v2H30zM9 80h61v2H9zM41 91h49v3H41zM19 113h64v2H19zM24 146h49v3H24z" />
      <path
        opacity=".8"
        d="M42 67h49l-1 4H52zM20 77h66v2H20zM31 101h55v4H45zM9 120h69l-1 5H36zM36 137h38v4H42zM43 156h29v3H48z"
      />
      <path
        opacity=".58"
        d="M19 65h5v4h-5zM30 67h7v3h-7zM7 99h5v5H7zM19 101h7v4h-7zM13 135h4v4h-4zM23 137h9v4h-9zM28 155h8v4h-8z"
      />
    </g>
  );
}

// Shared by standalone, poster and console. Orbit echoes are drawn on
// both sides of the globe, with the near edge passing in front of HT.
function Dial({
  light = false,
  phase = 0,
  live = false,
}: {
  light?: boolean;
  phase?: number;
  live?: boolean;
}) {
  const id = "ht" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const ink = light ? "#00532c" : "#59ff71";
  const paper = light ? "#f3f1dc" : "#010703";
  const grid = light ? "#187648" : "#4bff75";
  const glow = "url(#" + id + "halation)";
  const emblem = "#" + id + "letter";
  const ground = "#" + id + "earth";
  const orbit = "#" + id + "arc";
  const signal = (
    <>
      <g className={live ? "ht-trail" : undefined} fill="none" stroke={light ? "#c1410a" : "#ff7720"}>
        <path d="M86 29.9C134 22 173 5 143.35-13.69" strokeWidth="2.25" />
        <path d="M108 31Q180 11 149-12" strokeWidth="1.1" opacity=".85" />
      </g>
      <g className="ht-satellite" transform={satellite(SIGNAL_HOME)}>
        {!light && <circle r="10.5" fill="#ff5608" filter={glow} />}
        <circle
          r="10.8"
          fill={"url(#" + id + "amber)"}
          stroke={light ? "#943200" : "#ff8b28"}
          strokeWidth="1"
        />
        {!light && <circle r="10.8" fill={"url(#" + id + "raster)"} opacity=".74" />}
      </g>
    </>
  );
  return (
    <g>
      {!light && <Phosphor id={id} />}
      <defs>
        <linearGradient id={id + "face"} x1="0" y1="0" x2=".08" y2="1">
          {(light
            ? ["#10824b", "#00662e", "#17452b", "#075328", "#00301f", "#066b3e"]
            : ["#efffeb", "#a0ff9c", "#4afa68", "#25d950", "#75ff78", "#1ae54d"]
          ).map((color, i) => (
            <stop key={i} offset={[0, 0.075, 0.38, 0.6, 0.65, 1][i]} stopColor={color} />
          ))}
        </linearGradient>
        <linearGradient id={id + "wall"} x1="0" y1="0" x2="0" y2="1">
          <stop stopColor={light ? "#032011" : "#11a745"} />
          <stop offset=".48" stopColor="#073321" />
          <stop offset=".7" stopColor={light ? "#18432e" : "#1a9742"} />
          <stop offset="1" stopColor="#06311e" />
        </linearGradient>
        <radialGradient id={id + "limb"} cx=".46" cy=".45" r=".55">
          <stop stopColor={paper} />
          <stop offset=".72" stopColor={paper} />
          <stop offset="1" stopColor={light ? "#dce9c8" : "#093620"} />
        </radialGradient>
        <radialGradient id={id + "amber"} cx=".38" cy=".25" r=".74">
          <stop stopColor="#ffdb83" />
          <stop offset=".35" stopColor="#ff942a" />
          <stop offset=".78" stopColor="#ff5713" />
          <stop offset="1" stopColor="#f73908" />
        </radialGradient>
        <g id={id + "earth"} fill="none" stroke={grid} strokeWidth=".96">
          <circle r="96" strokeWidth="1.8" />
          {meridians.map((i) => (
            <path key={i} className="ht-meridian" d={meridian(i, -1.48 + phase)} />
          ))}
          {Array.from({ length: 13 }, (_, i) => {
            const phi = ((i - 6) * Math.PI) / 14,
              r = 96 * Math.cos(phi);
            return <ellipse key={i} cy={94.52 * Math.sin(phi)} rx={r} ry={r * 0.175} />;
          })}
        </g>
        <path id={id + "letter"} d={sigil} transform="translate(91 57) skewX(-14) scale(1.27)" />
        {live && (
          <>
            <g id={id + "signal"}>{signal}</g>
            {/* The two halves share a single path. The globe masks the far half. */}
            <clipPath id={id + "near"}>
              <rect x="-190" y="0" width="380" height="80" />
            </clipPath>
            <clipPath id={id + "far"}>
              <rect x="-190" y="-80" width="380" height="80" />
            </clipPath>
          </>
        )}
        <path id={id + "arc"} d="M-155 0A155 36 0 0 0 155 0" fill="none" />
      </defs>
      <g transform="translate(160 110) rotate(-16)">
        <g fill="none" stroke={ink}>
          {[0, 1, 2, 3].map((i) => (
            <ellipse
              key={i}
              rx={155 - i * 7}
              ry={36 + i * 3.4}
              strokeWidth={i === 0 ? 2.4 : 1.25}
              opacity={[0.93, 0.64, 0.41, 0.22][i]}
            />
          ))}
        </g>
        {live && <use href={"#" + id + "signal"} clipPath={"url(#" + id + "far)"} />}
        <circle r="96" fill={"url(#" + id + "limb)"} />
        {!light && (
          <>
            <use href={ground} filter={glow} opacity=".69" />
            <circle
              r="97"
              fill="none"
              stroke="#55ffc2"
              strokeWidth=".9"
              transform="translate(-.8 0)"
              opacity=".77"
            />
          </>
        )}
        <use href={ground} opacity={light ? ".73" : ".89"} />
      </g>
      <Wake ink={ink} />
      {!light && <use href={emblem} filter={glow} fill={ink} opacity=".92" />}
      <use
        href={emblem}
        stroke={paper}
        fill={paper}
        strokeWidth="7"
        strokeLinejoin="round"
        transform="translate(-5 4)"
      />
      <use href={emblem} stroke={paper} fill={paper} strokeWidth="5" strokeLinejoin="round" />
      {Array.from({ length: 7 }, (_, i) => (
        <use
          key={i}
          href={emblem}
          transform={"translate(" + (i - 7) + " " + (7 - i) + ")"}
          fill={"url(#" + id + "wall)"}
        />
      ))}
      {!light && (
        <g>
          <use href={emblem} fill="#ec4742" transform="translate(1.25 .15)" opacity=".78" />
          <use href={emblem} fill="#52ffe3" transform="translate(-1.18 0)" opacity=".83" />
        </g>
      )}
      <use href={emblem} fill={"url(#" + id + "face)"} stroke={light ? paper : "#b3ffb6"} strokeWidth=".65" />
      <path
        d="M91 57h38l-3 2H93l-16 61zM140 57h119l-4 2H140zM180 82h3l-7 26h-2z"
        fill={light ? "#badaac" : "#ecffdc"}
      />
      {!light && <use href={emblem} fill={"url(#" + id + "raster)"} />}
      <g transform="translate(160 110) rotate(-16)">
        <use href={orbit} stroke={paper} strokeWidth="7.4" />
        {!light && <use href={orbit} stroke={ink} filter={glow} strokeWidth="4.5" opacity=".83" />}
        <use href={orbit} stroke={ink} strokeWidth="3.9" />
        <use
          href={orbit}
          stroke={light ? "#357354" : "#e3ffc7"}
          strokeWidth="1.18"
          transform="translate(0 -.63)"
        />
        <path d="M-145 19C-116 59 87 61 139 23C87 63-120 63-145 19Z" fill={ink} opacity=".77" />
        <path d="M-132 32C-81 66 68 65 119 36C67 67-87 67-132 32Z" fill={ink} opacity=".47" />
        {live ? <use href={"#" + id + "signal"} clipPath={"url(#" + id + "near)"} /> : signal}
      </g>
      {!light && <Glint id={id} x={114} y={57} size={0.7} />}
    </g>
  );
}

function Alloy({
  light = false,
  flat = false,
  live = false,
}: {
  light?: boolean;
  flat?: boolean;
  live?: boolean;
}) {
  const id = "chrome" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const letters = "#" + id + "letters";
  const outlines = (
    <g fillRule="evenodd">
      {wordmarkPaths.map(([x, d]) => (
        <path key={x} d={d} transform={"translate(" + x + " 0)"} />
      ))}
    </g>
  );
  if (flat)
    return (
      <g transform="translate(17 3) skewX(-13)" fill="currentColor">
        {outlines}
      </g>
    );
  // Hard horizon, dark underside and a second, narrow reflected strip.
  const bands = light
    ? [
        "#668577",
        "#132d24",
        "#1f392d",
        "#648777",
        "#294034",
        "#10281c",
        "#092a1d",
        "#36563e",
        "#091e19",
        "#395e49",
      ]
    : [
        "#fcfff7",
        "#b6cbca",
        "#738493",
        "#d6e8df",
        "#fffef0",
        "#15232d",
        "#405555",
        "#c1d3c8",
        "#fcfff3",
        "#899f9d",
      ];
  return (
    <g transform="translate(17 3) skewX(-13)">
      {!light && <Phosphor id={id} />}
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
          {[0, 0.074, 0.26, 0.4, 0.475, 0.49, 0.56, 0.68, 0.86, 1].map((p, i) => (
            <stop key={p} offset={p} stopColor={bands[i]} />
          ))}
        </linearGradient>
        <linearGradient
          id={id + "shine"}
          gradientUnits="userSpaceOnUse"
          x1="0"
          x2="671"
          y1="0"
          y2="-19"
          gradientTransform="skewX(-21)"
        >
          {[0, 0.09, 0.131, 0.148, 0.184, 0.45, 0.57, 0.62, 0.643, 0.67, 0.77, 0.782, 0.801, 1].map(
            (offset, i) => (
              <stop
                key={i}
                offset={offset}
                stopColor="#f6fff4"
                stopOpacity={[0, 0, 0.16, 0.63, 0, 0, 0.32, 0, 0.43, 0, 0, 0.71, 0, 0][i]}
              />
            ),
          )}
        </linearGradient>
        {live && (
          <linearGradient
            className="ht-sheen"
            id={id + "pass"}
            gradientUnits="userSpaceOnUse"
            x1="-95"
            x2="95"
            y1="0"
            y2="0"
            gradientTransform="translate(-130 0) skewX(-23)"
          >
            <stop stopColor="white" stopOpacity="0" />
            <stop offset=".41" stopColor="#edfef3" stopOpacity=".14" />
            <stop offset=".54" stopColor="white" stopOpacity={light ? ".22" : ".58"} />
            <stop offset=".63" stopColor="white" stopOpacity=".18" />
            <stop offset="1" stopColor="white" stopOpacity="0" />
          </linearGradient>
        )}
        <g id={id + "letters"}>{outlines}</g>
      </defs>
      {!light && <use href={letters} fill="#b8f9e5" opacity=".36" filter={"url(#" + id + "halation)"} />}
      {[6, 5, 4, 3, 2, 1].map((n) => (
        <use
          key={n}
          href={letters}
          transform={"translate(" + -n * 0.41 + " " + n + ")"}
          fill={light ? "#97a78b" : n === 6 ? "#5a7774" : "#213937"}
        />
      ))}
      {!light && (
        <>
          <use href={letters} fill="#fd7161" transform="translate(1.55 .4)" opacity=".76" />
          <use href={letters} fill="#65ffe6" transform="translate(-1.42 -.3)" opacity=".8" />
        </>
      )}
      <use
        href={letters}
        fill={"url(#" + id + ")"}
        stroke={light ? "#24372d" : "#faffee"}
        strokeWidth="1.25"
        strokeLinejoin="round"
      />
      {live && <use href={letters} fill={"url(#" + id + "pass)"} />}
      {!light && (
        <>
          <use href={letters} fill={"url(#" + id + "shine)"} />
          <use href={letters} fill={"url(#" + id + "raster)"} opacity=".65" />
          <Glint id={id} x={184} y={32} size={0.7} />
          <Glint id={id} x={587} y={1.5} size={1.26} />
        </>
      )}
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
  live = false,
  phase = 0,
}: {
  light?: boolean;
  poster?: boolean;
  mark?: boolean;
  live?: boolean;
  phase?: number;
}) {
  const id = "plate" + useId().replace(/[^a-zA-Z0-9]/g, "");
  if (mark)
    return (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 220" role="img" aria-label="HomeTower">
        <Dial light={light} phase={phase} />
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
      {poster && <rect width="800" height="1000" fill={light ? "#f3f1dc" : "#000"} />}
      <g transform={poster ? "translate(57 243) scale(.953)" : "translate(0 0)"}>
        {!light && (
          <>
            <defs>
              <radialGradient id={id + "field"}>
                <stop stopColor="#094629" stopOpacity=".6" />
                <stop offset=".64" stopColor="#042611" stopOpacity=".37" />
                <stop offset="1" stopColor="#021a0b" stopOpacity="0" />
              </radialGradient>
            </defs>
            <ellipse cx="360" cy="184" rx="344" ry="178" fill={"url(#" + id + "field)"} />
          </>
        )}
        <g transform="translate(91 -3) scale(1.68)">
          <Dial light={light} phase={phase} live={live} />
        </g>
        <g transform="translate(17 383) scale(.99)">
          <Alloy light={light} live={live} />
        </g>
        <text
          x="364"
          y="495"
          textAnchor="middle"
          fontFamily="Arial,Helvetica,sans-serif"
          fontSize="19"
          fontWeight="700"
          letterSpacing="7"
          fill={light ? "#15432b" : "#d4e2d3"}
        >
          HOME NETWORK SYSTEMS
        </text>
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
