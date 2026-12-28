import { useState } from "react";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";

export function RevokeDevice({ device, busy, revoke }: {
  device: OnboardDevice; busy: boolean; revoke: (id: string) => Promise<void>;
}) {
  const t = useT();
  const [confirmation, confirm] = useState("");
  const identity = JSON.stringify([device.id, device.address, device.port, device.alias, device.hostKeyFingerprint, device.adoption]);
  if (confirmation !== identity) return <button type="button" className="btn btn-sm btn-danger"
    disabled={busy} onClick={() => confirm(identity)}>{t("ld.revoke")}</button>;
  return <div className="cm-revoke" role="group" aria-label={t("ld.revoke")}>
    <strong><bdi>{device.alias}</bdi> · {device.address}:{device.port} · {device.code}</strong>
    <p>{t("fleet.warning")}</p>
    <button type="button" className="btn btn-sm" onClick={() => confirm("")}>{t("common.cancel")}</button>
    <button type="button" className="btn btn-sm btn-danger" disabled={busy} onClick={() => {
      confirm("");
      void revoke(device.id).catch(() => { /* the console reports the failure */ });
    }}>{t("fleet.confirm")}</button>
  </div>;
}
