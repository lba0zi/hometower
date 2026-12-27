import { useId } from "react";

// The only moving layers are light and water. No snapshot of the console.
export default function Beacon() {
  const id = useId();
  return (
    <svg className="beacon" aria-hidden="true" viewBox="0 0 360 200" fill="none">
      <defs>
        <linearGradient id={id + "ray"}>
          <stop stopColor="#fff6bd" stopOpacity=".92" />
          <stop offset="1" stopColor="#ffd35c" stopOpacity="0" />
        </linearGradient>
        <radialGradient id={id + "sun"}>
          <stop stopColor="#fff4ad" />
          <stop offset=".25" stopColor="#ffd26a" stopOpacity=".62" />
          <stop offset="1" stopColor="#ffb339" stopOpacity="0" />
        </radialGradient>
        <filter id={id + "melt"} filterUnits="userSpaceOnUse" x="110" y="33" width="152" height="50">
          <feGaussianBlur stdDeviation="2.5" />
          <feColorMatrix values="1 0 0 0 0  0 1 0 0 0  0 0 1 0 0  0 0 0 22 -9" />
        </filter>
      </defs>
      <g stroke="#61dcff" opacity=".22">
        {[46, 72, 100, 134].map((r) => (
          <circle key={r} cx="186" cy="73" r={r} strokeDasharray="2 5" />
        ))}
        <path d="M10 140L107 88 180 138 277 74 360 135M46 161L170 87 330 165" />
      </g>
      <g fill="#adf7ff">
        {[
          [72, 58],
          [126, 42],
          [314, 145],
          [275, 28],
          [241, 89],
          [100, 146],
          [169, 14],
          [306, 65],
          [57, 113],
        ].map(([x, y]) => (
          <circle key={x} cx={x} cy={y} r="1.4" />
        ))}
      </g>
      <path fill="#1568a3" opacity=".38" d="M0 144L70 127 111 136 135 130 224 140 290 104 347 136 360 118V148H0Z" />
      <g stroke="#2ad7ea">
        <ellipse cx="184" cy="148" rx="143" ry="35" opacity=".48" />
        <ellipse cx="184" cy="148" rx="108" ry="24" opacity=".7" />
        <ellipse cx="184" cy="148" rx="80" ry="16" opacity=".45" />
        <path d="M36 126L115 165 186 140 296 155 328 133M115 165L145 182M296 155L264 177" />
      </g>
      {[
        [36, 126],
        [115, 165],
        [296, 155],
        [328, 133],
        [264, 177],
        [145, 182],
      ].map(([x, y]) => (
        <g key={x}>
          <circle cx={x} cy={y} r="10" fill="#2ef8fc" opacity=".2" />
          <circle cx={x} cy={y} r="4" stroke="#8dfdff" strokeWidth="2" fill="#139ec9" />
        </g>
      ))}
      <path fill="#08255a" stroke="#4487d3" d="M136 145L162 127H210L239 145 209 153H161Z" />
      <path fill="#439aff" d="M170 76H202L215 142H157Z" />
      <path fill="#103b8f" d="M186 76H202L215 142H186Z" />
      <path fill="#e6f5ff" d="M166 97L205 84 208 99 163 114ZM160 131L210 114 213 128 170 142H157Z" />
      <path fill="#1248aa" opacity=".45" d="M186 76H202L215 142H186Z" />
      <path fill="#0a2362" d="M160 69H212L203 81H169ZM178 142V129A8 8 0 0 1 194 129V142Z" />
      <path d="M166 68V47H206V68ZM186 31V22" stroke="#90cbff" strokeWidth="3" />
      <path fill="#3a91f6" d="M159 47L186 29 213 47Z" />
      <path fill="#104091" d="M186 29L213 47H186Z" />
      <circle cx="186" cy="22" r="3" fill="#ffcf59" />
      <g className="sweep" fill={"url(#" + id + "ray)"}>
        <path d="M186 58L360 7V77Z" />
        <path d="M186 58L360 7V77Z" transform="translate(372 0) scale(-1 1)" />
      </g>
      <circle cx="186" cy="58" r="43" fill={"url(#" + id + "sun)"} />
      <g fill="#fff8c9" filter={"url(#" + id + "melt)"}>
        <circle cx="186" cy="58" r="10" />
        <circle className="drop east" cx="186" cy="58" r="6" />
        <circle className="drop west" cx="186" cy="58" r="6" />
      </g>
    </svg>
  );
}
