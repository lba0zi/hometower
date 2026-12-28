import { useEffect, useRef, useState } from "react";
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

export default function Services({ device, names, version, busy, act }: Props) {
  const t = useT();
  const [rows, setRows] = useState<ServiceResult["rows"]>();
  const [filter, setFilter] = useState("");
  const [current, setCurrent] = useState<{ name: string; action: ServiceAction; result: ServiceResult }>();
  const [loading, setLoading] = useState("");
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
    setLoading(name || "list");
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
      setLoading("");
    }
  };
  const filtered = rows?.filter(row => row.name.toLowerCase().includes(filter.trim().toLowerCase()));
  const feedback = current && <div className="svc-result" role="status">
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
    <p className="hint">{t("svc.scope")} {t("tab.vault")} → {t("wl.title")}</p>
    {loading && <div className="svc-load" role="status">{t("svc.working")}</div>}
    {!current?.name && feedback}
    {names.map(name => <div key={name} className="svc-row">
      <div className="svc-head"><bdi>{name}</bdi>
        <button type="button" disabled={disabled} className="btn btn-sm" onClick={() => void run("status", name)}>{t("svc.status")}</button>
      </div>
      {name === current?.name && feedback}
    </div>)}
    {filtered && <div className="svc-list">
      <label className="field">{t("svc.filter")} · {filtered.length}
        <input type="search" className="input" value={filter} onChange={e => setFilter(e.target.value)} />
      </label>
      <ul>{filtered.map(row => <li key={row.name} className="svc-head"><bdi>{row.name}</bdi>
        <span className={row.state === "active" ? "chip ok" : "hint"}>{labelFor(t, "service", row.state)}</span></li>)}</ul>
    </div>}
  </section>;
}
