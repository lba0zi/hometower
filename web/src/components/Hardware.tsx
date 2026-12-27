import { useId } from "react";

// Illustrations represent broad classes only. Never classify by a name,
// address, group or vendor. A platform string may itself be a class.
export function Hardware({ kind, online }: { kind?: string; online?: boolean }) {
  const id = useId();
  const paint = (name: string) => `url(#${id}-${name})`;
  const led = online === false ? "#8c9190" : online ? "#68ffb1" : "#ff8135";
  const gradient = (name: string, colors: string[]) => (
    <linearGradient id={id + "-" + name} x2="100%" y2="30%">
      {colors.map((color, i) => (
        <stop key={i} offset={i / (colors.length - 1)} stopColor={color} />
      ))}
    </linearGradient>
  );
  const repeat = (n: number, draw: (i: number) => React.ReactNode) =>
    Array.from({ length: n }, (_, i) => <g key={i}>{draw(i)}</g>);
  function casework(x: number, y: number, w: number, h: number, d: number, front: React.ReactNode, black = false) {
    return (
      <g transform={`translate(${x} ${y})`}>
        <path
          d={`M0 0l${d} ${-d * 0.56}l${w} ${w * 0.18}l${-d} ${d * 0.56}Z`}
          fill={paint(black ? "dark" : "cap")}
          stroke="#ffffff55"
        />
        <g transform={`translate(${w} ${w * 0.18}) skewY(-29.25)`}>
          <rect width={d} height={h} fill={paint(black ? "dark" : "side")} />
          {d > 15 &&
            repeat(9, (i) => (
              <rect
                x={d * 0.14 + i * d * 0.08}
                y={h * 0.64}
                width={d * 0.037}
                height={h * 0.21}
                rx=".6"
                fill="#141616"
                opacity=".65"
              />
            ))}
        </g>
        <g transform="skewY(10.2)">
          <rect width={w} height={h} rx="1.4" fill={paint(black ? "dark" : "face")} stroke="#fff6" strokeWidth=".65" />
          {front}
        </g>
      </g>
    );
  }
  const socket = (
    <g>
      <rect width="8" height="3.5" rx=".6" fill="#111516" stroke="#8a8e90" strokeWidth=".5" />
      <path d="M1 2h6" stroke="#478abc" />
    </g>
  );
  const screen = (
    <>
      <rect x="2" y="2" width="80" height="47" rx="1" fill={paint("screen")} />
      <path d="M2 45Q30 15 82 13V49H2" fill="#ffffff16" />
      <circle cx="42" cy="1" r=".65" fill="#859296" />
    </>
  );
  const art = () => {
    switch (kind?.toLowerCase()) {
      case "server":
      case "nas":
        return casework(
          17,
          35,
          73,
          61,
          34,
          <>
            {repeat(4, (i) => (
              <g transform={`translate(${4 + i * 14} 5)`}>
                <rect width="13" height="51" rx="2" fill="#101314" />
                <rect x="1" y="1" rx="1" width="11" height="42" fill={paint("dark")} />
                <rect x="4" y="4" width="5" height="1.6" rx=".8" fill={led} />
                <circle cx="6.5" cy="47" r="2.1" fill="#999" />
                <path d="M6.5 46v2" stroke="#222" />
              </g>
            ))}
            <circle cx="66" cy="10" r="3.6" fill="#3b4346" />
            <circle cx="66" cy="10" r="1" fill={led} />
            <g transform="translate(62 49)">{socket}</g>
          </>,
        );
      case "router":
      case "network":
        return (
          <>
            {[36, 111].map((x) => (
              <g key={x} transform={`translate(${x} ${x * 0.18})`}>
                <rect y="8" width="5" height="59" rx="2" fill={paint("dark")} />
                <rect y="54" width="6" height="12" rx="1" />
              </g>
            ))}
            {casework(
              10,
              67,
              95,
              18,
              29,
              <>
                {repeat(6, (i) => (
                  <g transform={`translate(${6 + 12 * i} 5)`}>
                    <rect width="10" height="8" fill="#101111" stroke={i ? "#999" : "#fd7936"} />
                    <path d="M2 2h6" stroke="#ceb171" strokeDasharray=".8 .5" />
                  </g>
                ))}
                <circle cx="87" cy="9" r="2" fill={led} />
              </>,
              true,
            )}
          </>
        );
      case "phone":
      case "android":
        return (
          <g transform="translate(0 4) skewX(-6)">
            {casework(
              52,
              6,
              45,
              91,
              5,
              <>
                <rect x="2" y="2" width="41" height="87" fill={paint("screen")} rx="4" />
                <path d="M2 82Q15 35 43 31V84Q43 89 39 89H6Q2 89 2 82" fill="#ffffff22" />
                <rect x="17" y="4" width="11" height="3" rx="1.5" />
                <path stroke="white" d="M17 86h12" />
              </>,
              true,
            )}
          </g>
        );
      case "macos":
      case "laptop":
        return (
          <>
            {casework(42, 19, 84, 51, 4, screen, true)}
            {casework(10, 88, 84, 5, 32, null)}
            <g transform="matrix(1 .18 1 -.56 10 88)">
              {repeat(5, (j) =>
                repeat(12, (i) => (
                  <rect x={5 + i * 6.25} y={13 + j * 3.5} width="5.6" height="3" rx=".5" fill="#282928" />
                )),
              )}
              <rect x="29" y="1" width="26" height="10" fill="#afb1b3" />
            </g>
          </>
        );
      case "tv":
        return (
          <g transform="translate(1 12) scale(1.37)">
            {casework(6, 8, 84, 51, 4, screen, true)}
            <path d="M21 62l-6 6m61 4 5 7" stroke="#282828" strokeWidth="3" />
          </g>
        );
      case "windows":
      case "computer":
      case "workstation":
        return casework(
          32,
          24,
          43,
          78,
          39,
          <>
            <circle cx="32" cy="9" r="4" fill="#282929" />
            <circle cx="32" cy="9" r="1.8" fill={led} />
            <g transform="translate(7 8)">{socket}</g>
            {repeat(13, (i) => (
              <path d={`M6 ${23 + 3.8 * i}h31`} stroke="#343737" strokeWidth="2" strokeDasharray="1.4 1" />
            ))}
          </>,
        );
      default:
        return casework(
          18,
          53,
          73,
          36,
          33,
          <>
            <circle cx="12" cy="18" r="4" stroke="#606566" fill="#242726" />
            <circle cx="12" cy="18" r="1.4" fill={led} />
            <g transform="translate(44 16)">{socket}</g>
            <g transform="translate(56 16)">{socket}</g>
          </>,
        );
    }
  };
  return (
    <svg className="hardware" viewBox="0 0 144 120" aria-hidden="true">
      <defs>
        {gradient("cap", ["#ecebe5", "#fff", "#c4c6c7"])}
        {gradient("face", ["#b8bab9", "#eeede8", "#c3c3be", "#a7a9a8"])}
        {gradient("side", ["#545858", "#8b9193"])}
        {gradient("dark", ["#454948", "#242626", "#121516"])}
        {gradient("screen", ["#212323", "#73402e", "#f57233"])}
        <radialGradient id={id + "-shadow"}>
          <stop stopOpacity=".48" />
          <stop offset="1" stopOpacity="0" />
        </radialGradient>
      </defs>
      <ellipse cx="73" cy="96" rx="70" ry="21" fill={paint("shadow")} />
      {art()}
    </svg>
  );
}
