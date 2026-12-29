import { useState } from "react";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import type { OnboardDevice, Wizard } from "../types";
import { sshActionError } from "./RouterGuide";

export interface IdentityActions {
  device: OnboardDevice;
  updateAddress: (id: string, address: string, port: number) => Promise<void>;
  probe: (id: string) => Promise<void>;
  confirm: (id: string, algorithm: string, fingerprint: string) => Promise<void>;
}

// Only a matching, unbound registration may be confirmed here. Rebinding
// an existing device stays in the separate host-key comparison flow.
export function EndpointIdentity({ guide, actions, busy }: {
  guide: Wizard;
  actions: IdentityActions;
  busy: boolean;
}) {
  const t = useT(), lang = useLang();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [editing, edit] = useState(false);
  const [address, setAddress] = useState(guide.address);
  const [port, setPort] = useState(String(guide.port));
  const d = actions.device;
  const wireless = guide.protocol === "adb-tls" && guide.osFamily === "android";
  if (d.id !== guide.deviceId || d.address !== guide.address || d.port !== guide.port ||
      d.username !== guide.username || d.protocol !== guide.protocol || (!wireless && d.protocol !== "ssh") || d.adoption !== "pending_verify" ||
      d.hostKeyFingerprint || guide.hostKeyFingerprint || !guide.resumeAvailable) return null;

  const disabled = busy || pending || d.paused || guide.paused;
  const { observedAlgorithm: algorithm, observedFingerprint: fingerprint } = d;
  const observed = !editing && d.reachability === "online" && algorithm && fingerprint && d.observedAt;
  const run = async (action: () => Promise<void>) => {
    if (disabled) return;
    setError("");
    setPending(true);
    try {
      await action();
    } catch (cause) {
      setError(sshActionError(t, cause, t("wiz.failure")));
    } finally {
      setPending(false);
    }
  };

  return <section className="ssh-identity" aria-busy={pending}>
    <strong>{t("detail.nextStep")} · {t(observed ? "wiz.step.fingerprint_verified" : wireless ? "dev.protocol.adb-tls" : "wiz.step.ssh_reachable")}</strong>
    <code>{!wireless && d.username + "@"}{d.address} · {d.port}</code>
    <button type="button" className="btn btn-sm" disabled={disabled}
      onClick={() => { edit(!editing); setError(""); setAddress(d.address); setPort(String(d.port)); }}>
      {t(editing ? "common.cancel" : "ld.editAddress")}
    </button>
    {editing && <div className="form-grid">
      <label className="field"><span>{t("reg.address")}</span>
        <input className="input" value={address} disabled={disabled} onChange={e => setAddress(e.target.value)} />
      </label>
      <label className="field"><span>{t(wireless ? "reg.port.adb" : "reg.port")}</span>
        <input className="input" inputMode="numeric" value={port} disabled={disabled} onChange={e => setPort(e.target.value)} />
      </label>
      <button type="button" className="btn btn-primary"
        disabled={disabled || !address.trim() || !/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535 ||
          (address.trim() === d.address && Number(port) === d.port)}
        onClick={() => void run(() => actions.updateAddress(d.id, address.trim(), Number(port)))}>{t("ld.saveAddress")}</button>
    </div>}
    {observed && <div className="fingerprint">
      <span className="hint">{t("wiz.probeAt", { time: formatStamp(observed, lang) })}</span>
      <code className="fingerprint-value">{algorithm} {fingerprint}</code>
      <span>{t(wireless ? "androidPair.pin" : "wiz.probeHint")}</span>
      <button type="button" className="btn btn-primary" disabled={disabled}
        onClick={() => void run(() => actions.confirm(d.id, algorithm, fingerprint))}>{t("ld.confirm")}</button>
    </div>}
    {!editing && <button type="button" className={observed ? "btn btn-sm" : "btn btn-primary"} disabled={disabled}
      onClick={() => void run(() => actions.probe(d.id))}>{t("ld.probe")}</button>}
    {error && <span className="notice stop" role="alert">{error}</span>}
  </section>;
}
