// Technical plates identify device classes, never a specific product.
// Only the provided platform determines the drawing. Labels carry status.
export function Hardware({ kind, online }: { kind?: string; online?: boolean }) {
  const light = (x: number, y: number) => (
    <rect x={x} y={y} width="6" height="4" stroke="none" fill={online ? "var(--brand)" : "var(--ink-3)"} />
  );
  const face = <path d="M53 41l7 5-7 5M65 51h12" strokeWidth="3" />;
  const slots = (x: number, y: number, n: number) => (
    <path d={Array.from({ length: n }, (_, i) => "M" + (x + 5 * i) + " " + y + "v6").join("")} />
  );
  function plate() {
    switch (kind?.toLowerCase()) {
      case "server":
      case "nas":
        return (
          <>
            <path d="M35 27l16-12h61v73l-16 14H35zM35 27h61l16-12M96 27v75" />
            {[0, 1].map((i) => (
              <g key={i} transform={"translate(" + (44 + i * 25) + " 36)"}>
                <rect width="19" height="48" rx="2" />
                <path d="M5 41h9M4 8h11M4 12h11M4 16h11" />
              </g>
            ))}
            <path d="M101 36l6-5m-6 11 6-5m-6 11 6-5m-6 11 6-5M44 93h25" />
            {light(81, 91)}
          </>
        );
      case "router":
      case "network":
        return (
          <>
            <path d="M29 70V28q2-6 5 0v42M109 62V24q2-6 5 0v38" />
            <path d="M14 76l21-17h96v19l-21 17H14zM14 76h96l21-17M110 76v19" />
            {slots(23, 83, 7)}
            {light(94, 83)}
            <path d="M51 32q19-19 38 0M57 39q13-13 26 0M63 46q7-7 14 0" />
            <path d="M54 67h49M50 70h49" strokeWidth="1" />
          </>
        );
      case "phone":
      case "android":
        return (
          <>
            <rect x="50" y="13" width="46" height="93" rx="6" />
            <rect x="55" y="25" width="36" height="65" />
            <path d="M68 19h10M60 81v-4m5 4v-8m5 8V69m5 12V65M78 33h7v4h-7z" />
            {light(70, 96)}
          </>
        );
      case "macos":
      case "laptop":
        return (
          <>
            <path d="M21 75V22q0-4 4-4h94q4 0 4 4v53L136 92v6H8v-6zM21 75h102M8 92h128" />
            <rect x="28" y="25" width="88" height="43" />
            <path d="M31 81h82M27 86h90M60 95h24" />
            {face}
            {light(113, 93)}
          </>
        );
      case "tv":
        return (
          <>
            <rect x="12" y="20" width="120" height="76" rx="6" />
            <rect x="19" y="27" width="91" height="62" rx="12" />
            <circle cx="121" cy="37" r="5" />
            <circle cx="121" cy="54" r="5" />
            <path d="M115 69h11m-11 4h11M26 96v6h10v-6M108 96v6h10v-6M55 42l24 16-24 16z" />
            {light(118, 81)}
          </>
        );
      case "windows":
      case "computer":
      case "workstation":
        return (
          <>
            <path d="M28 21l15-9h70v55l-13 9H28zM28 21h72l13-9M100 21v55" />
            <rect x="34" y="27" width="60" height="39" rx="6" />
            {face}
            {light(83, 69)}
            <path d="M40 76v6h49v-6M28 82h75l12 15v6H15v-6zM15 97h100M32 87h66M28 92h74" />
          </>
        );
      default:
        return (
          <>
            <path d="M17 57l25-21h87v29l-25 21H17zM17 57h87l25-21M104 57v29" />
            {slots(27, 69, 8)}
            {light(88, 69)}
            <path d="M114 58l8-7m-8 13 8-7m-8 13 8-7M46 45h34M41 49h34" />
          </>
        );
    }
  }
  return (
    <svg
      className="hardware"
      viewBox="0 0 144 120"
      aria-hidden="true"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.1"
      strokeLinejoin="round"
    >
      {plate()}
    </svg>
  );
}
