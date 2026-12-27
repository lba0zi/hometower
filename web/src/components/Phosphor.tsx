// A static CRT exposure. Every tile is seeded, so the exported artwork
// and the console have exactly the same grain, even after a refresh.
export function Phosphor({ id }: { id: string }) {
  return (
    <defs>
      <filter
        id={id + "halation"}
        colorInterpolationFilters="sRGB"
        x="-60%"
        y="-90%"
        width="220%"
        height="280%"
      >
        <feGaussianBlur stdDeviation="2.5" result="core" />
        <feGaussianBlur in="SourceGraphic" stdDeviation="7.5" result="spill" />
        <feMerge>
          <feMergeNode in="spill" />
          <feMergeNode in="core" />
        </feMerge>
      </filter>
      <filter id={id + "grain"} x="0" y="0" width="100%" height="100%" colorInterpolationFilters="sRGB">
        <feTurbulence
          type="fractalNoise"
          baseFrequency=".56 .8"
          seed="84"
          numOctaves="2"
          stitchTiles="stitch"
        />
        <feColorMatrix values="3 0 0 0 -1  3 0 0 0 -1  3 0 0 0 -1  0 0 0 0 1" />
      </filter>
      <pattern id={id + "raster"} width="96" height="96" patternUnits="userSpaceOnUse">
        <rect width="96" height="96" filter={"url(#" + id + "grain)"} opacity=".18" />
        <path d="M0 12h36m7 0h8M57 69h26M19 78h10M4 31h8" stroke="#ecfff6" strokeWidth=".6" opacity=".21" />
        <path d="M0 2h96" stroke="black" strokeWidth="1.1" opacity=".34" />
        <path
          d={Array.from({ length: 31 }, (_, i) => "M0 " + (5 + i * 3) + "h96").join("")}
          stroke="#000"
          strokeWidth=".94"
          opacity=".29"
        />
      </pattern>
      <radialGradient id={id + "flare"}>
        <stop stopColor="#fffef6" />
        <stop offset=".17" stopColor="#d1fff7" stopOpacity=".84" />
        <stop offset=".46" stopColor="#5af7cd" stopOpacity=".24" />
        <stop offset="1" stopColor="#40f882" stopOpacity="0" />
      </radialGradient>
    </defs>
  );
}

export function Glint({ id, x, y, size }: { id: string; x: number; y: number; size: number }) {
  return (
    <g transform={"translate(" + x + " " + y + ") scale(" + size + ")"} fill="#fffff5">
      <circle r="19" fill={"url(#" + id + "flare)"} />
      <path d="M-36 0l34-1 2-15 1 15 35 1-35 1-1 15-2-15z" />
      <path d="M-7-7L0-1 7-7 1 0 7 7 0 1-7 7-1 0Z" opacity=".84" />
    </g>
  );
}
