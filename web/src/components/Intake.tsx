import { useEffect, useRef, useState } from "react";
import { importSSH, rotateSSHKey } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";
import { CredentialMaintenance } from "./CredentialMaintenance";
import { labelFor } from "./CodeLabel";

type Row = { alias: string; address: string; port: number; user: string; os: "linux" | "macos" | "windows"; group: string; raw: string };

export function parseRegistrations(input: string, devices: OnboardDevice[]) {
  const rows: Row[] = [];
  const invalid: number[] = [];
  const endpoint = (host: string, port: number) => host.toLowerCase().replace(/\.$/, "") + "|" + port;
  const known = new Set(devices.filter(d => d.protocol === "ssh").map(d => endpoint(d.address, d.port)));
  input.split(/\r?\n/).forEach((raw, i) => {
    if (!raw.trim()) return;
    const [alias, address, user, number = "", platform = "", group = "", ...more] = raw.split(",").map(value => value.trim());
    const os = platform.toLowerCase() || "linux";
    const port = number ? Number(number) : 22;
    if (!alias || alias.length > 80 || group.length > 80 || !user || !address ||
      !/^[\w.-]{1,128}\$?$/.test(user) || !/^[\w:][\w.:-]{0,252}$/.test(address) ||
      /["\p{Cc}]/u.test(raw) || more.length || !/^\d{0,5}$/.test(number) || port < 1 || port > 65535 ||
      (os !== "linux" && os !== "windows" && os !== "macos") || rows.length >= 50 ||
      known.has(endpoint(address, port))) {
      invalid.push(i + 1);
      return;
    }
    known.add(endpoint(address, port));
    rows.push({ alias, address, port, user, os, group, raw });
  });
  return { rows, invalid };
}

type Props = {
  mode?: "bulk" | "credentials";
  devices: OnboardDevice[];
  busy: boolean;
  act: (work: () => Promise<unknown>) => Promise<void>;
  open: (device: OnboardDevice) => Promise<void>;
};

function Rotation({ device, busy, act }: Pick<Props, "busy" | "act"> & {device: OnboardDevice}) {
  const t = useT();
  const [approval, approve] = useState("");
  const [result, setResult] = useState<"rotated" | "rotateFail" | null>(null);
  const target = JSON.stringify([device.id, device.hostKeyFingerprint, device.publicKey, device.username,
    device.address, device.port, device.osFamily, device.sshProfile]);
  useEffect(() => {
    if (!approval) return;
    const timer = window.setTimeout(() => approve(""), 60000);
    return () => window.clearTimeout(timer);
  }, [approval]);
  if (device.adoption !== "managed" || device.protocol !== "ssh" || !device.hostKeyFingerprint ||
    !device.publicKey || device.paused || device.credentialStatus !== "stored") return null;
  const submit = async () => {
    if (busy || approval !== target) return;
    approve("");
    setResult(null);
    await act(async () => {
      try {
        const response = await rotateSSHKey(device);
        setResult(response.verified ? "rotated" : "rotateFail");
      } catch {
        // A lost reply can follow a committed key switch. Refresh before
        // the operator considers any further action. Never retry here.
        setResult("rotateFail");
      }
    });
  };
  return <div className="field">
    {approval === target ? <>
      <p className="notice warn">{t("m1.rotateHint")}</p>
      <code>{device.username}@{device.address} · {device.port} · {device.hostKeyFingerprint}</code>
      <div className="btn-row">
        <button type="button" className="btn btn-sm" onClick={() => approve("")}>{t("common.cancel")}</button>
        <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={() => void submit().catch(() => {})}>{t("m1.rotate")}</button>
      </div>
    </> : <button type="button" className="btn btn-sm" disabled={busy}
      onClick={() => { approve(target); setResult(null); }}>{t("m1.rotate")}</button>}
    {result && <p role="status">{t(`m1.${result}`)}</p>}
  </div>;
}

export function Intake({ devices, busy, act, open, mode }: Props) {
  const t = useT();
  const [input, setInput] = useState("");
  const [completed, setCompleted] = useState(0);
  const pending = useRef(false);
  const { rows, invalid } = parseRegistrations(input, devices);
  const register = async () => {
    if (pending.current || busy || !rows.length || invalid.length) return;
    pending.current = true;
    setCompleted(0);
    try {
      await act(async () => {
        const result = await importSSH(rows.map(({ alias, address, user, port, os, group }) =>
          ({ alias, address, user, port, os, group })));
        setCompleted(result.count);
        setInput("");
      });
    } finally {
      pending.current = false;
    }
  };
  return <>
    {mode !== "credentials" && <details className="card registration">
      <summary>{t("m1.bulk")}</summary>
      <p className="card-sub">{t("m1.rows")} {t("reg.sub")}</p>
      <label className="field">
        {t("reg.alias")}, {t("reg.address")}, {t("reg.user")} [, {t("reg.port")}, linux/macOS/Windows, {t("disc.group")}]
        <textarea className="input" rows={4} autoComplete="off" spellCheck={false} maxLength={32768}
          placeholder="Lab, lab.local, operator, 22, linux, Lab" value={input} disabled={busy}
          onChange={e => { setInput(e.target.value); setCompleted(0); }} />
      </label>
      {invalid.length > 0 && <p role="alert" className="notice warn">{t("m1.invalid")} · {invalid.slice(0, 50).join(", ")}</p>}
      {rows.map(row => <div key={row.raw} className="watch-tools">
        <bdi>{row.alias}</bdi><code>{row.user}@{row.address} · {row.port}</code><span>{row.os} · {row.group}</span>
      </div>)}
      <button type="button" className="btn btn-primary" disabled={busy || !rows.length || !!invalid.length}
        onClick={() => void register().catch(() => {})}>{t("m1.register", { count: rows.length })}</button>
      {completed > 0 && <p role="status">{t("m1.bulk")} · {completed} ✓</p>}
    </details>}
    {mode !== "bulk" && devices.length > 0 && <details open={mode === "credentials"} className="card registration">
      <summary>{t("m1.credentials")} · {devices.length}</summary>
      {devices.map(d => <div key={d.id} className="watch-tools">
        <bdi>{d.alias}</bdi>
        <code>{d.protocol.toUpperCase()} · {d.code} · {d.username}@{d.address} · {d.port}</code>
        <span className={d.credentialStatus === "stored" ? "chip ok" : "chip warn"}>
          {labelFor(t, "credential", d.credentialStatus)}
        </span>
        {d.lastFailure?.code === "host_key_mismatch" && <strong className="chip warn">{t("code.denied_host_key_mismatch")}</strong>}
        <Rotation device={d} busy={busy} act={act} />
        <CredentialMaintenance key={JSON.stringify([d.id,d.publicKey,d.hostKeyFingerprint,d.address,d.port,d.paused,d.username])} device={d} busy={busy} act={act} />
        {d.remoteCleanupPending && <span className="chip warn">{t("dev.cleanupPending")}</span>}
        <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void act(() => open(d)).catch(() => {})}>
          {t(d.protocol === "ssh" && d.adoption !== "revoked" ? "ld.guide" : "common.detail")}
        </button>
      </div>)}
    </details>}
  </>;
}
