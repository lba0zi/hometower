import type { Translate } from "../i18n";
import type { Device, OnboardDevice } from "../types";
import { labelFor } from "./CodeLabel";

type Unit = Device | OnboardDevice;

export function needsSetup(device: Unit) {
  return device.adoption === "pending_verify" || device.adoption === "pairable";
}

// A successful probe is not a completed setup. Only a managed device can
// be shown as connected, and pausing it keeps the underlying binding.
export function connectionState(device: Unit): keyof typeof icons {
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

const icons = {
  online: "M3 8l3.5 3.5L13 4.5",
  offline: "M8 2a6 6 0 1 0 .01 0M4 8h8",
  unknown: "M3 8h10",
  pending: "M8 2a6 6 0 1 0 .01 0M8 5v3l2 1.5",
  paused: "M5 3v10M11 3v10",
  revoked: "M3 3l10 10M13 3L3 13",
  unsupported: "M8 2a6 6 0 1 0 .01 0M4 12l8-8",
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
      <span className="link-tag">
        <svg aria-hidden="true" viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d={icons[state]} />
        </svg>
        {label}
      </span>
      {detail && <span className="link-detail">{detail}</span>}
    </span>
  );
}
