import { useEffect, useRef, useState } from "react";
import { manageService, type ServiceAction, type ServiceResult } from "../api";
import { useT } from "../i18n";
import type { Observation, OnboardDevice } from "../types";
import { labelFor } from "./CodeLabel";
import { ServiceModule, serviceState, statusKeys } from "./ServiceModule";
import "./services.css";

interface Props {
  device: OnboardDevice;
  names: string[];
  observations?: Observation[];
  version: string;
  busy: boolean;
  act: (run: () => Promise<unknown>) => Promise<void>;
}

export default function Services({ device, names, observations = [], version, busy, act }: Props) {
  const t = useT();
  const mac = device.osFamily === "macos";
  const targetName = (name: string) => mac ? "system/" + name : name;
  const [rows, setRows] = useState<ServiceResult["rows"]>();
  const [filter, setFilter] = useState("");
  const [current, setCurrent] = useState<{ name: string; action: ServiceAction; result: ServiceResult }>();
  const [loading, setLoading] = useState<{ name: string; sending: boolean }>();
  const [expanded, setExpanded] = useState("");
  const [page, setPage] = useState(0);
  const [bucket, setBucket] = useState(-1);
  const [samples, setSamples] = useState<Map<string, { state: string; time: number }>>(new Map());
  const remember = (name: string, state?: string) => {
    const time = Date.now();
    setSamples((old) => new Map(old).set(name, { state: state ?? "unknown", time }));
  };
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
        const result = await manageService(device.id, version, action, name, token, device);
        if (result.outcome === "listed") {
          setRows(result.rows ?? []);
          setPage(0);
          setFilter("");
          setBucket(-1);
          // launchctl list reports the login session. It cannot provide
          // status for system/<label>, even if the labels are identical.
          if (mac) return;
          const time = Date.now();
          setSamples((old) => {
            const next = new Map(old);
            for (const row of result.rows ?? [])
              if (row.state !== "unknown" || device.sshProfile !== "openwrt")
                next.set(row.name, { state: row.state, time });
            return next;
          });
        } else {
          if (name) remember(name, result.outcome === "unknown" ? undefined : result.state);
          setCurrent({ name, action, result });
        }
      });
    } catch {
      if (name) remember(name);
      setCurrent({ name, action, result: { outcome: token ? "unknown" : "failed" } });
    } finally {
      lock.current = false;
      setLoading(undefined);
    }
  };
  const phase = loading
    ? loading.sending
      ? "sending"
      : "reading"
    : (current?.result.outcome ?? (rows ? "listed" : "idle"));
  const lookup = (name: string) => {
    if (loading?.name === name) return 3;
    const item = observations.find((o) => o.service === name);
    const local = samples.get(name);
    if (local && local.time >= (item?.sampledAtUnixMs ?? 0)) return serviceState(local.state);
    return serviceState(item?.resultCode === "ok" ? item.data?.service?.state : undefined);
  };
  const matches = rows
    ?.map((row) => ({ ...row, signal: mac ? serviceState(row.state) : lookup(row.name) }))
    .filter((row) => row.name.toLowerCase().includes(filter.trim().toLowerCase()));
  const filtered = matches?.filter((row) => bucket < 0 || row.signal === bucket);
  const pages = Math.max(1, Math.ceil((filtered?.length ?? 0) / 8));
  const toggle = (id: string) => setExpanded((old) => (old === id ? "" : id));
  const feedback = current && (
    <div className="svc-result" data-result={current.result.outcome} role="status">
      {current.result.state && <b>{labelFor(t, "service", current.result.state)} · </b>}
      {current.result.outcome === "preview" && current.result.token ? (
        <div className="svc-confirm">
          <strong>
            {t("svc.preview")} · {device.alias} ({device.address}) · {targetName(current.name)} · {t(`svc.${current.action}`)}
          </strong>
          <p>{t("svc.warning")}</p>
          <button type="button" className="btn btn-sm" disabled={disabled} onClick={() => setCurrent(undefined)}>
            {t("common.cancel")}
          </button>{" "}
          <button
            type="button"
            className="btn btn-sm"
            disabled={disabled}
            onClick={() => void run(current.action, current.name, current.result.token)}
          >
            {t("svc.confirm")}
          </button>
        </div>
      ) : (
        <>
          {current.result.outcome !== "listed" && t(`svc.${current.result.outcome}`)}
          {current.result.outcome === "checked" && (
            <div className="svc-actions">
              {(["start", "stop", "restart"] as const)
                .filter((op) =>
                  op === "start"
                    ? ["inactive", "failed"].includes(current.result.state ?? "")
                    : current.result.state === "active",
                )
                .map((op) => (
                  <button
                    key={op}
                    type="button"
                    disabled={disabled}
                    className="btn btn-sm"
                    onClick={() => void run(op, current.name)}
                  >
                    {t(`svc.${op}`)}
                  </button>
                ))}
            </div>
          )}
        </>
      )}
    </div>
  );
  return (
    <section className="wizard-block svc" data-phase={phase} aria-label={t("svc.title")}>
      <div className="svc-head">
        <h4 className="block-title">{t("svc.title")}</h4>
        <button className="btn btn-sm" type="button" disabled={disabled} onClick={() => void run("list", "")}>
          {t("svc.list")}
        </button>
      </div>

      <p className="hint svc-caption">
        <span style={{ visibility: loading ? "hidden" : "visible" }}>
          {mac && <>{t("m7desktop.system")} </>}{t("svc.scope")} {t("tab.vault")} → {t("wl.title")}
        </span>
        <span role="status">{loading && t("svc.working")}</span>
      </p>
      {!current?.name && feedback}
      {names.length > 0 && (
        <div className="svc-grid">
          {names.map((name, index) => (
            <div
              key={name}
              className="svc-row"
              data-state={lookup(name)}
              data-large={expanded === name}
              data-selected={current?.name === name}
            >
              <ServiceModule
                name={name}
                state={lookup(name)}
                index={index}
                expanded={expanded === name}
                onToggle={() => toggle(name)}
              />
              <button
                type="button"
                disabled={disabled}
                className="svc-query btn btn-sm"
                onClick={() => void run("status", name)}
              >
                {t("svc.status")}
              </button>
              {name === current?.name && feedback}
            </div>
          ))}
        </div>
      )}
      {filtered && (
        <div className="svc-list">
          <label className="field">
            {t("svc.filter")} · {filtered.length}
            <input
              type="search"
              className="input"
              value={filter}
              onChange={(e) => {
                setFilter(e.target.value);
                setPage(0);
              }}
            />
          </label>
          <div className="svc-actions" role="group" aria-label={t("svc.filter")}>
            {(["disc.filter.all", ...statusKeys] as const).map((key, n) => (
              <button
                key={key}
                type="button"
                className="btn btn-sm"
                aria-pressed={bucket === n - 1}
                onClick={() => {
                  setBucket(n - 1);
                  setPage(0);
                }}
              >
                {t(key)} · {matches?.filter((row) => !n || row.signal === n - 1).length}
              </button>
            ))}
          </div>
          <ul className="svc-grid">
            {filtered.slice(page * 8, page * 8 + 8).map((row, index) => (
              <li
                key={row.name}
                className="svc-row"
                data-state={row.signal}
                data-large={expanded === "list:" + row.name}
              >
                <ServiceModule
                  name={row.name}
                  index={page * 8 + index}
                  state={row.signal}
                  expanded={expanded === "list:" + row.name}
                  onToggle={() => toggle("list:" + row.name)}
                />
              </li>
            ))}
          </ul>
          {pages > 1 && (
            <div className="svc-head">
              <button className="btn btn-sm" type="button" disabled={!page} onClick={() => setPage(page - 1)}>
                {t("module.prev")}
              </button>
              {page + 1} / {pages}
              <button
                className="btn btn-sm"
                type="button"
                disabled={page + 1 >= pages}
                onClick={() => setPage(page + 1)}
              >
                {t("module.next")}
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
