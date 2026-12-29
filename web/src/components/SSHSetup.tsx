import { useRef, useState } from "react";
import { listSSHProfiles } from "../api";
import { osFamilyLabel, useT } from "../i18n";
import type { Wizard, OSFamily, KeyInstallOptions, VerifyResult } from "../types";

export type ChangePlatform = (guide: Wizard, family: OSFamily) => Promise<void>;

export function PlatformPicker({ guide, busy, onChange }: {
  guide: Wizard;
  busy: boolean;
  onChange?: ChangePlatform;
}) {
  const t = useT();
  const [family, setFamily] = useState(guide.osFamily);
  const [failed, setFailed] = useState(false);
  if (!onChange || guide.protocol !== "ssh" || guide.sshProfile || (!guide.resumeAvailable && !guide.connectionVerified)) return null;
  const disabled = busy || guide.paused;
  return (
    <div className="field">
      <label>
        <span>{t("reg.os")}</span>
        <select className="select" value={family} disabled={disabled} onChange={(e) => {
          setFamily(e.target.value as OSFamily);
          setFailed(false);
        }}>
          {(["linux", "macos", "windows"] as const).map((os) => (
            <option key={os} value={os}>{osFamilyLabel(t, os)}</option>
          ))}
        </select>
      </label>
      <span className="hint">{t("ssh.platformHint")}</span>
      <button type="button" className="btn btn-sm" disabled={disabled || family === guide.osFamily}
        onClick={() => {
          setFailed(false);
          void onChange(guide, family).catch(() => setFailed(true));
        }}>{t("ssh.correct")}</button>
      {failed && <span role="alert">{t("ssh.mismatch")}</span>}
    </div>
  );
}

type ProfileProps = {
  guide: Wizard;
  busy: boolean;
  install: (id: string, password: string, options?: KeyInstallOptions) => Promise<VerifyResult>;
};

// Discard local file, passphrase and profile selection on any binding change.
export function ProfileInstall(props: ProfileProps) {
  const g = props.guide;
  const binding = [g.deviceId, g.username, g.address, g.port, g.hostKeyFingerprint, g.paused, g.authorizedKeyLine];
  return <BoundProfileInstall key={JSON.stringify(binding)} {...props} />;
}

function BoundProfileInstall({ guide, busy, install }: ProfileProps) {
  const t = useT();
  const file = useRef<HTMLInputElement>(null);
  const pass = useRef<HTMLInputElement>(null);
  const [keyError, setKeyError] = useState(false);
  const [profiles, setProfiles] = useState<string[]>([]);
  const [name, select] = useState("");
  const [state, setState] = useState<"idle" | "loading" | "ready" | "saving" | "ok" | "error">("idle");
  const disabled = busy || guide.paused || state === "loading" || state === "saving" || state === "ok";
  const useIdentity = async () => {
    const chosen = file.current?.files?.[0];
    if (disabled || !chosen || !file.current || !pass.current) return;
    const passphrase = pass.current.value;
    file.current.value = "";
    pass.current.value = "";
    setKeyError(true);
    if (!chosen.size || chosen.size > 32768) {
      setState("error");
      return;
    }
    setState("saving");
    try {
      const identity = await chosen.text();
      if (!file.current) return;
      if (!identity.trim()) throw new Error();
      const result = await install(guide.deviceId, "", { identity, passphrase, expectedFingerprint: guide.hostKeyFingerprint });
      setState(result.online ? "ok" : "error");
    } catch {
      setState("error");
    }
  };
  const load = async () => {
    setKeyError(false);
    setState("loading");
    select("");
    setProfiles([]);
    try {
      setProfiles(await listSSHProfiles(guide.deviceId));
      setState("ready");
    } catch {
      setState("error");
    }
  };
  const connect = async () => {
    if (disabled || !name || !profiles.includes(name)) return;
    setKeyError(false);
    setState("saving");
    try {
      const result = await install(guide.deviceId, "", { localProfile: name, expectedFingerprint: guide.hostKeyFingerprint });
      setState(result.online ? "ok" : "error");
    } catch {
      setState("error");
    }
  };
  return (
    <section className="wizard-block fold">
      <p className="hint">{t("ssh.profileHint")}</p>
      <p className="mono">{guide.username}@{guide.address} · {guide.port}</p>
      <button type="button" className="btn btn-sm" disabled={disabled} onClick={() => void load()}>
        {t("ssh.lookup")}
      </button>
      {state === "ready" && profiles.length === 0 && <p role="status">{t("ssh.empty")}</p>}
      {profiles.length > 0 && (
        <div className="form-grid">
          <label className="field">
            <span>{t("ssh.profile")}</span>
            <select className="select" value={name} disabled={disabled} onChange={(event) => select(event.target.value)}>
              <option value="">{t("grant.choose")}</option>
              {profiles.map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </label>
          <button type="button" className="btn btn-sm btn-primary" disabled={disabled || !name} onClick={() => void connect()}>
            {state === "saving" ? t("wiz.password.busy") : t("ssh.connect")}
          </button>
        </div>
      )}
      <details onToggle={e => {
        if (!e.currentTarget.open && file.current && pass.current) {
          file.current.value = "";
          pass.current.value = "";
        }
      }}>
        <summary>{t("m1.identity")}</summary>
        <p className="mono">{guide.hostKeyFingerprint}</p>
        <div className="form-grid">
          <label className="field">{t("m1.identity")} · ≤ 32 KiB
            <input type="file" className="input" disabled={disabled} ref={file} />
          </label>
          <label className="field">{t("m1.passphrase")}
            <input type="password" className="input" disabled={disabled} autoComplete="off" ref={pass} maxLength={1024} />
          </label>
          <button type="button" className="btn btn-sm btn-primary" disabled={disabled} onClick={() => void useIdentity()}>
            {t("ssh.connect")}
          </button>
        </div>
      </details>
      {state === "ok" && <p role="status">{t("wiz.verified")}</p>}
      {state === "error" && <p role="alert">{t(keyError ? "m1.keyError" : "ssh.error")}</p>}
    </section>
  );
}
