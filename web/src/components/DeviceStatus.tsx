import type { Translate } from "../i18n";
import type { Device, OnboardDevice } from "../types";
import { labelFor } from "./CodeLabel";

type Unit = Device | OnboardDevice;
type Signal = "online" | "pending" | keyof typeof symbols;

export function needsSetup(device: Unit) {
  return device.adoption === "pending_verify" || device.adoption === "pairable";
}

// A successful probe is not a completed setup. Only a managed device can
// be shown as connected, and pausing it keeps the underlying binding.
export function connectionState(device: Unit): Signal {
  if (device.adoption === "revoked" || device.adoption === "unsupported") return device.adoption;
  if ("paused" in device && device.paused) return "paused";
  if (needsSetup(device)) return "pending";
  if (device.adoption === "managed" && (device.reachability === "online" || device.reachability === "offline")) {
    return device.reachability;
  }
  return "unknown";
}

export function isConnected(device: Unit) {
  return connectionState(device) === "online";
}

// The two live marks have different silhouettes even on a monochrome
// display. Keep the plates self-contained: no shared IDs or timers per device.
function SignalMark({ state }: { state: Signal }) {
  return (
    <svg className="signal-mark" aria-hidden="true" focusable="false" viewBox="0 0 96 64" fill="none">
      {state === "online" ? (
        <>
          <g transform="rotate(-17 48 32)" stroke="currentColor">
            <ellipse cx="48" cy="32" rx="46" ry="13" opacity=".42" />
            <ellipse cx="48" cy="32" rx="43" ry="11" strokeWidth="1.6" />
          </g>
          <g stroke="currentColor" strokeWidth="1.15" transform="rotate(12 48 32)">
            <circle cx="48" cy="32" r="25.3" fill="var(--signal-ground)" strokeWidth="2" />
            <ellipse cx="48" cy="32" rx="18" ry="25" />
            <ellipse cx="48" cy="32" rx="7" ry="25" />
            <ellipse cx="48" cy="32" rx="25" ry="9" />
            <path d="M28 17q20 9 40 0M28 47q20-9 40 0M23 32h50" />
          </g>
          <g transform="rotate(-17 48 32)" stroke="currentColor">
            <path d="M5 32a43 11 0 0 0 86 0" strokeWidth="2.2" />
            <path d="M2 32a46 13 0 0 0 92 0" />
            <g className="signal-orbit" stroke="none">
              <circle r="6" fill="var(--signal-ground)" />
              <circle r="4.8" fill="var(--signal-pip)" />
              <path d="M-3-1h4" stroke="var(--ink)" strokeWidth="1.5" />
            </g>
          </g>
          <path d="M26 30h12l8 8 19-20h13L46 51z" fill="var(--signal-ground)" stroke="var(--signal-ground)" strokeWidth="5" />
          <path d="M26 29h12l8 8 19-20h13L46 50z" fill="currentColor" />
          <path d="M28 30h9l9 9 20-21h9" stroke="var(--signal-glint)" strokeWidth="1.4" />
        </>
      ) : state === "pending" ? (
        <>
          <g stroke="currentColor" transform="translate(48 32) skewX(-13)">
            <path d="M-5-26a26 26 0 0 0 0 52M5 26a26 26 0 0 0 0-52" strokeWidth="2" />
            <path d="M-6-21a22 22 0 0 0 0 42M6 21a22 22 0 0 0 0-42" strokeWidth="3.5" />
            <path d="M-5-16a17 17 0 0 0 0 32M5 16a17 17 0 0 0 0-32" strokeWidth="1.5" />
            <path d="M0-32v11M0 21v11M-39 0h9M30 0h9" strokeWidth="2" />
            <path className="signal-sweep" d="M0 0V-26M-5-24h10" strokeWidth="2.5" />
            <circle r="5.5" strokeWidth="2" fill="var(--signal-ground)" />
            <path fill="var(--signal-glint)" stroke="none" d="M-2-2h4v4h-4z" />
          </g>
          <path fill="currentColor" d="M2 36h22l-1 2H2zM8 41h24l-1 3H8zM62 21h26v2H61zM70 26h24v2H69z" />
        </>
      ) : (
        <>
          <g stroke="currentColor" transform="translate(48 32) skewX(-13)">
            <path d="M-26-6a27 27 0 0 1 52 0M-26 6a27 27 0 0 0 52 0" strokeWidth="2" />
            <path d="M-19-10a22 22 0 0 1 38 0M-19 10a22 22 0 0 0 38 0" strokeWidth="3" />
            <path d="M-44-4h15m-11 4h10m-6 4h7m73 0H29m11-4H30m6-4h-7" strokeWidth="2" />
          </g>
          <path d={symbols[state]} fill="currentColor" transform="translate(48 32) skewX(-13)" />
          {state === "offline" && <path fill="var(--signal)" d="M45 29h6v6h-6z" />}
        </>
      )}
    </svg>
  );
}

const symbols = {
  offline: "M-28-2h7l6-11 6 11h2v4h-5l-3-6-3 6h-10zM28 2h-7l-6 11-6-11H7v-4h5l3 6 3-6h10z",
  paused: "M-11-13h8v26h-8zM3-13h8v26H3z",
  unknown: "M-15-3h6v6h-6zM-3-3h6v6H-3zM9-3h6v6H9z",
  revoked: "M-17-12h10l7 7 7-7h10L5 0l12 12H7L0 5l-7 7h-10L-5 0z",
  unsupported: "M-18 13L11-13h8l-29 26z",
};

export function deviceStatus(t: Translate, device: Unit) {
  const state = connectionState(device);
  const label = needsSetup(device) ? t("dev.notManaged") : labelFor(t, "adoption", device.adoption);
  const detail = {
    online: t("dev.online"),
    offline: t("dev.offline"),
    unknown: t("dev.unknownReach"),
    pending: device.adoption === "pending_verify" ? t("dev.adoption.pending_verify") : t("dev.awaitingConnection"),
    paused: t("detail.paused"),
    revoked: "",
    unsupported: "",
  }[state];
  return { state, label, detail, text: detail ? label + " · " + detail : label } as const;
}

export function DeviceStatus({ status }: { status: ReturnType<typeof deviceStatus> }) {
  const { state, label, detail, text } = status;
  return (
    <span className="device-status" data-link={state} title={text}>
      <SignalMark state={state} />
      <span className="link-copy">
        <span className="link-tag">{label}</span>
        {detail && <span className="link-detail">{detail}</span>}
      </span>
    </span>
  );
}
