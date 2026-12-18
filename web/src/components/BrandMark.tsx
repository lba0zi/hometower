import { useId } from "react";

// Inline counterpart of docs/assets/hometower-mark.svg. The title beside it names the app.
export default function BrandMark() {
  const id = `ht-brand-${useId()}`;

  return (
    <svg className="brand-mark" viewBox="0 0 128 128" aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id={`${id}-taper`} x1="0" y1="0" x2="0" y2="100%">
          <stop offset="0" stopColor="#3385eb" />
          <stop offset="1" stopColor="#163b9a" />
        </linearGradient>
        <linearGradient id={`${id}-facet`} x1="0" y1="0" x2="0" y2="100%">
          <stop offset="0" stopColor="#0a2254" />
          <stop offset="1" stopColor="#194391" />
        </linearGradient>
        <radialGradient id={`${id}-glow`} cx=".5" cy=".5" r=".5">
          <stop offset="0" stopColor="#ffbd27" stopOpacity="0.7" />
          <stop offset="0.5" stopColor="#ffac15" stopOpacity="0.22" />
          <stop offset="1" stopColor="#ffac15" stopOpacity="0" />
        </radialGradient>
      </defs>

      {/* Orbit and device links */}
      <ellipse cx="64" cy="74" rx="49" ry="28.29015" stroke="#0fc9df" strokeWidth="4.5" fill="none" />
      <ellipse cx="64" cy="74" rx="38" ry="21.939300000000003" stroke="#1456b7" strokeWidth="4" fill="none" />
      <path fill="none" stroke="#0fc9df" strokeWidth="5.5" d="M20 48.6L64 74L106 49.75M64 74L104 97.1" />
      <path fill="none" stroke="#18dcbc" strokeWidth="2" d="M20 48.6L64 74L106 49.75M64 74L105 97.67" />

      {/* Tower and beacon */}
      <path fill="#091e4e" d="M59 58.57L89 75.89L89 79.89L69 91.43L39 74.11L39 70.11Z" />
      <path fill="#1456b7" d="M39 70.11L69 87.43L69 91.43L39 74.11Z" />
      <path fill="#baf5ff" d="M59 58.57L89 75.89L69 87.43L39 70.11Z" />
      <path fill={`url(#${id}-taper)`} d="M46.5 29L69 41.99L80 35.64L87 75.31L69 85.7L41 69.54Z" />
      <path fill={`url(#${id}-facet)`} d="M69 41.99L80 35.64L87 75.31L69 85.7Z" />
      <g transform="translate(48.5 46) scale(0.84)">
        <path fill="#ffffff" d="M0 0L12 12V16L0 24V17L6 13L0 7ZM11 21L22 25V31L11 27Z" />
      </g>
      <path fill="#ffbd27" d="M73 65L81 60.4L82 65.4L73 70.6Z" />
      <path fill="#1456b7" d="M64 16.88L85 29L85 35L64 47.12L43 35L43 29Z" />
      <path fill="#39c7ff" d="M43 29L64 41.12L64 47.12L43 35Z" />
      <path fill="#baf5ff" d="M64 16.88L85 29L64 41.12L43 29Z" />
      <circle cx="64" cy="21" r="19" fill={`url(#${id}-glow)`} />
      <g transform="translate(64 18)">
        <path fill="#f57512" d="M0 -6.93L12 0L12 12L0 18.93L-12 12L-12 0Z" />
        <path fill="#ffbd27" d="M-12 0L0 6.93L0 18.93L-12 12Z" />
        <path fill="#ffda5d" d="M0 -6.93L12 0L0 6.93L-12 0Z" />
        <g transform="matrix(1 0.57735 0 1 -12 0)">
          <rect x="2" y="2" width="8" height="8" rx="0" fill="#fff5b9" />
        </g>
        <g transform="matrix(1 -0.57735 0 1 0 6.9282)">
          <rect x="2" y="2" width="8" height="8" rx="0" fill="#ffae25" />
        </g>
      </g>
      <path fill="#ffda5d" d="M52 18L64 7L76 18L64 25Z" />
      <path fill="#ffac15" d="M64 7L76 18L64 25Z" />
      <path fill="none" stroke="#ffac15" strokeWidth="4" strokeLinecap="round" d="M46 6Q37 14 44 22M82 6Q91 14 84 22" />

      {/* Workstation */}
      <path fill="#091e4e" d="M21 38.61L39 49L39 53L21 63.39L3 53L3 49Z" />
      <path fill="#1456b7" d="M3 49L21 59.39L21 63.39L3 53Z" />
      <path fill="#baf5ff" d="M21 38.61L39 49L21 59.39L3 49Z" />
      <g transform="translate(23 48)">
        <path fill="#091e4e" d="M0 -5.77L10 0L10 2L0 7.77L-10 2L-10 0Z" />
        <path fill="#2655a1" d="M-10 0L0 5.77L0 7.77L-10 2Z" />
        <path fill="#39c7ff" d="M0 -5.77L10 0L0 5.77L-10 0Z" />
        <path fill="#091e4e" d="M0 -11.31L4 -9L4 0L0 2.31L-4 0L-4 -9Z" />
        <path fill="#2655a1" d="M-4 -9L0 -6.69L0 2.31L-4 0Z" />
        <path fill="#baf5ff" d="M0 -11.31L4 -9L0 -6.69L-4 -9Z" />
        <path fill="#091e4e" d="M-13 -11V-32L10 -19V2L7 4L-16 -9V-30L-13 -32Z" />
        <path fill="#baf5ff" d="M-13 -32L10 -19L7 -17L-16 -30Z" />
        <g transform="matrix(1 0.57735 0 1 -16 -30)">
          <rect x="0" y="0" width="23" height="21" rx="0" fill="#2655a1" />
          <rect x="3" y="3" width="17" height="14" rx="0" fill="#15def4" />
        </g>
      </g>

      {/* Server */}
      <path fill="#091e4e" d="M107 38.61L125 49L125 53L107 63.39L89 53L89 49Z" />
      <path fill="#1456b7" d="M89 49L107 59.39L107 63.39L89 53Z" />
      <path fill="#baf5ff" d="M107 38.61L125 49L107 59.39L89 49Z" />
      <g transform="translate(107 28)">
        <path fill="#091e4e" d="M0 -7.51L13 0L13 21L0 28.51L-13 21L-13 0Z" />
        <path fill="#2655a1" d="M-13 0L0 7.51L0 28.51L-13 21Z" />
        <path fill="#baf5ff" d="M0 -7.51L13 0L0 7.51L-13 0Z" />
        <g transform="matrix(1 0.57735 0 1 -13 0)">
          <rect x="2" y="3" width="9" height="3" rx="0" fill="#15def4" />
          <rect x="2" y="9" width="9" height="3" rx="0" fill="#15def4" />
        </g>
        <g transform="matrix(1 -0.57735 0 1 0 7.5)">
          <rect x="3" y="3" width="4" height="4" rx="0" fill="#ffbd27" />
          <rect x="3" y="10" width="4" height="3" rx="0" fill="#ffbd27" />
        </g>
        <path fill="none" stroke="#f4fdff" strokeWidth="1.2" d="M-13 0L0 7.5L13 0" />
      </g>

      {/* Phone */}
      <path fill="#091e4e" d="M106 94.14L126 105.69L126 108.69L98 124.86L78 113.31L78 110.31Z" />
      <path fill="#1456b7" d="M78 110.31L98 121.86L98 124.86L78 113.31Z" />
      <path fill="#39c7ff" d="M106 94.14L126 105.69L98 121.86L78 110.31Z" />
      <g transform="translate(102 105)">
        <path fill="#1456b7" d="M5 -10.97L19 -2.89L19 0.11L-5 13.97L-19 5.89L-19 2.89Z" />
        <path fill="#39c7ff" d="M-19 2.89L-5 10.97L-5 13.97L-19 5.89Z" />
        <path fill="#f4fdff" d="M5 -10.97L19 -2.89L-5 10.97L-19 2.89Z" />
        <path fill="#091e4e" d="M-16 3L5 -9L16 -3L-5 9Z" />
        <path fill="#15def4" d="M-11 2L5 -7.2L13 -2.6L-3 6.6Z" />
        <path fill="#f4fdff" d="M-12.8 3L-7.8 5.88L-6.4 5.08L-11.4 2.2Z" />
      </g>
    </svg>
  );
}
