import { type CSSProperties, useEffect, useRef, useState } from "react";
import { manageService, type ServiceAction, type ServiceResult } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";
import { labelFor } from "./CodeLabel";
import "./services.css";

interface Props {
  device: OnboardDevice;
  names: string[];
  version: string;
  busy: boolean;
  act: (run: () => Promise<unknown>) => Promise<void>;
}

// A symbolic signal trace, not a sampled resource or a progress estimate.
function Signal({ phase }: { phase: ServiceResult["outcome"] | "reading" | "sending" | "idle" }) {
  const pending = phase === "reading" || phase === "sending";
  const warn = ["failed", "changed", "unknown", "mismatch", "preview"].includes(phase);
  const trace = phase === "idle" ? "M0 24H600"
    : phase === "verified" ? "M0 31H228V16H600"
    : phase === "preview" ? "M0 24H260V10H277V38H294V24H600"
    : warn ? "M0 24H240L249 10L267 38L276 24H325 M350 24H600"
    : phase === "listed" ? "M0 24H180V12H204V24H226V12H250V24H272V12H296V24H318V12H342V24H600"
    : "M0 24H182Q192 24 198 20T210 24T222 24L237 24L248 8L262 40L276 12L288 32L300 24H324L333 16L343 32L353 24H600";
  return <div className="svc-signal" data-phase={phase} data-warn={warn} aria-hidden="true">
    <svg key={phase} viewBox="0 0 600 48" preserveAspectRatio="none" fill="none" stroke="currentColor">
      <path className="svc-scale" d="M0 4H600M0 44H600" strokeWidth="6" strokeDasharray="1 9" />
      <path className="svc-scale" d="M0 5H600M0 43H600" strokeWidth="10" strokeDasharray="2 48" />
      <path className="svc-line" pathLength="1" d={trace} strokeWidth="2" />
      {pending && <path className="svc-pulse" pathLength="1" d={trace} strokeWidth="3" />}
    </svg>
  </div>;
}

export default function Services({ device, names, version, busy, act }: Props) {
  const t = useT();
  const [rows, setRows] = useState<ServiceResult["rows"]>();
  const [filter, setFilter] = useState("");
  const [current, setCurrent] = useState<{ name: string; action: ServiceAction; result: ServiceResult }>();
  const [loading, setLoading] = useState<{ name: string; sending: boolean }>();
  const lock = useRef(false);
  useEffect(() => {
    if (!current?.result.token) return;
    const timer = window.setTimeout(() => setCurrent({ ...current, result: { outcome: "changed" } }), 60000);
    return () => window.clearTimeout(timer);
  }, [current]);
  const disabled = busy || !!loading;
  const run = async (action: ServiceAction, name: string, token = "") => {
    if (disabled || lock.current) return;
    lock.current = true;
    setLoading({ name, sending: !!token });
    setCurrent(undefined);
    if (action === "list" || token) setRows(undefined);
    try {
      await act(async () => {
        const result = await manageService(device.id, version, action, name, token);
        if (result.outcome === "listed") setRows(result.rows ?? []);
        else setCurrent({ name, action, result });
      });
    } catch {
      setCurrent({ name, action, result: { outcome: token ? "unknown" : "failed" } });
    } finally {
      lock.current = false;
      setLoading(undefined);
    }
  };
  const phase = loading ? (loading.sending ? "sending" : "reading")
    : current?.result.outcome ?? (rows ? "listed" : "idle");
  const filtered = rows?.filter(row => row.name.toLowerCase().includes(filter.trim().toLowerCase()));
  const feedback = current && <div className="svc-result" data-result={current.result.outcome} role="status">
    {current.result.state && <b>{labelFor(t, "service", current.result.state)} · </b>}
    {current.result.outcome === "preview" && current.result.token ?
      <div className="svc-confirm">
        <strong>{t("svc.preview")} · {device.alias} ({device.address}) · {current.name} · {t(`svc.${current.action}`)}</strong>
        <p>{t("svc.warning")}</p>
        <button type="button" className="btn btn-sm" disabled={disabled} onClick={() => setCurrent(undefined)}>{t("common.cancel")}</button>{" "}
        <button type="button" className="btn btn-sm" disabled={disabled}
          onClick={() => void run(current.action, current.name, current.result.token)}>{t("svc.confirm")}</button>
      </div> : <>
        {current.result.outcome !== "listed" && t(`svc.${current.result.outcome}`)}
        {current.result.outcome === "checked" && <div className="svc-actions">
          {(["start", "stop", "restart"] as const).filter(op => op === "start"
            ? ["inactive", "failed"].includes(current.result.state ?? "") : current.result.state === "active")
            .map(op => <button key={op} type="button" disabled={disabled} className="btn btn-sm"
              onClick={() => void run(op, current.name)}>{t(`svc.${op}`)}</button>)}
        </div>}
      </>}
  </div>;
  return <section className="wizard-block svc" aria-label={t("svc.title")}>
    <div className="svc-head">
      <h4 className="block-title">{t("svc.title")}</h4>
      <button className="btn btn-sm" type="button" disabled={disabled} onClick={() => void run("list", "")}>{t("svc.list")}</button>
    </div>
    <Signal phase={phase} />
    <p className="hint svc-caption">
      <span style={{ visibility: loading ? "hidden" : "visible" }}>{t("svc.scope")} {t("tab.vault")} → {t("wl.title")}</span>
      <span role="status">{loading && t("svc.working")}</span>
    </p>
    {!current?.name && feedback}
    {names.map(name => <div key={name} className="svc-row" data-busy={loading?.name === name}
      data-selected={current?.name === name}>
      <div className="svc-head"><bdi><span className="svc-lamps" aria-hidden="true"><i /><i /><i /></span>{name}</bdi>
        <button type="button" disabled={disabled} className="btn btn-sm" onClick={() => void run("status", name)}>{t("svc.status")}</button>
      </div>
      {name === current?.name && feedback}
    </div>)}
    {filtered && <div className="svc-list">
      <label className="field">{t("svc.filter")} · {filtered.length}
        <input type="search" className="input" value={filter} onChange={e => setFilter(e.target.value)} />
      </label>
      <ul>{filtered.map((row, index) => <li key={row.name} className="svc-head"
        style={{ "--svc-delay": Math.min(index, 7) * 32 + "ms" } as CSSProperties}><bdi>{row.name}</bdi>
        <span className={row.state === "active" ? "chip ok" : "hint"}>{labelFor(t, "service", row.state)}</span></li>)}</ul>
    </div>}
  </section>;
}
