import { useEffect, useRef, useState } from "react";
import { fetchTasks, updateTasks, type InspectionTask } from "../api";
import type { OnboardDevice } from "../types";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import { Batch } from "./Operations";
import { labelFor } from "./CodeLabel";
import "./tasks.css";

const stateLabels = {
  running: "inspect.running",
  queued: "jobs.queue",
  failed: "audit.filter.failed",
  success: "code.ok",
  canceled: "appr.decision.canceled",
  skipped: "batch.skip",
  interrupted: "code.interrupted",
} as const;
export default function Tasks({
  devices,
  disabled,
}: {
  devices: OnboardDevice[];
  disabled: boolean;
}) {
  const t = useT(),
    lang = useLang();
  const [jobs, setJobs] = useState<InspectionTask[]>([]);
  const [selection, select] = useState<Record<string, string>>({});
  const [parallel, limit] = useState(1);
  const [operation, choose] = useState("");
  const [group, filter] = useState("");
  const [halt, stop] = useState(true);
  const [search, find] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, error] = useState(false);
  const [offline, disconnect] = useState(false);
  const [revision, reload] = useState(0);
  const lock = useRef(false);
  useEffect(() => {
    let live = true,
      timer: number;
    async function sync() {
      try {
        const { tasks } = await fetchTasks();
        if (live) {
          setJobs(tasks);
          disconnect(false);
        }
      } catch {
        if (live) disconnect(true);
      }
      if (live) timer = window.setTimeout(() => void sync(), 2000);
    }
    void sync();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [revision]);
  const active = jobs[0]?.state === "running";
  const options = devices.filter(
    (d) =>
      d.adoption === "managed" &&
      d.protocol === "ssh" &&
      !d.paused &&
      d.inspectionCard?.version &&
      !d.inspectionCard.stopped,
  );
  const visible = options.filter(
    (d) =>
      (!group || group === d.group) &&
      (!operation || d.inspectionCard?.taskOptions?.includes(operation)),
  );
  const order = Object.keys(selection);
  const stale = order.some(
    (id) =>
      !visible.some(
        (d) => d.id === id && selection[id] === d.inspectionCard?.version,
      ),
  );
  async function dispatch(id?: string) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    error(false);
    try {
      await updateTasks(
        id
          ? { action: "cancel", id }
          : {
              action: "inspect",
              operation,
              versions: selection,
              order,
              parallel,
              stopOnFailure: halt,
            },
      );
      if (!id) select({});
    } catch {
      error(true);
    } finally {
      lock.current = false;
      setBusy(false);
      reload((v) => v + 1);
    }
  }
  return (
    <div className="stack task-center">
      <h2 className="section-title">{t("jobs.title")}</h2>
      <article className="card stack">
        <h3>{t("inspect.title")}</h3>
        <p className="hint">{t("jobs.hint")}</p>
        <div className="filter-bar">
          <select
            className="select"
            aria-label={t("inspect.title")}
            value={operation}
            onChange={(e) => {
              choose(e.target.value);
              select({});
            }}
          >
            <option value="">{t("inspect.title")}</option>
            {["system_health", "disk_usage", "service_health"].map((op) => (
              <option key={op} value={op}>
                {labelFor(t, "action", op)}
              </option>
            ))}
          </select>
          <select
            className="select"
            aria-label={t("disc.group.all")}
            value={group}
            onChange={(e) => {
              filter(e.target.value);
              select({});
            }}
          >
            <option value="">{t("disc.group.all")}</option>
            {[...new Set(options.map((d) => d.group).filter(Boolean))].map(
              (g) => (
                <option key={g}>{g}</option>
              ),
            )}
          </select>
          <label>
            {t("jobs.parallel")}{" "}
            <select
              className="select"
              value={parallel}
              onChange={(e) => limit(Number(e.target.value))}
            >
              {[1, 2, 3, 4].map((n) => (
                <option key={n}>{n}</option>
              ))}
            </select>
          </label>
          <label>
            <input
              type="checkbox"
              checked={halt}
              onChange={(e) => stop(e.target.checked)}
            />{" "}
            {t("jobs.stop")}
          </label>
        </div>
        <div className="job-choices">
          {visible.map((d) => (
            <label key={d.id}>
              <input
                type="checkbox"
                checked={!!selection[d.id]}
                disabled={!selection[d.id] && order.length >= 32}
                onChange={(e) => {
                  const next = { ...selection };
                  if (e.target.checked) next[d.id] = d.inspectionCard!.version!;
                  else delete next[d.id];
                  select(next);
                }}
              />{" "}
              {d.alias || d.code} <small>{d.code}</small>
            </label>
          ))}
        </div>
        <div className="filter-bar">
          <button
            className="btn"
            disabled={visible.length === 0 || visible.length > 32}
            onClick={() =>
              select(
                Object.fromEntries(
                  visible.map((d) => [d.id, d.inspectionCard!.version!]),
                ),
              )
            }
          >
            {t("jobs.all")}
          </button>
          <button className="btn" onClick={() => select({})}>
            {t("common.cancel")}
          </button>
          <button
            className="btn btn-primary"
            disabled={
              disabled || busy || active || offline || stale || !order.length
            }
            onClick={() => void dispatch()}
          >
            {t("jobs.run")} · {order.length}/32
          </button>
        </div>
        {(failed || stale || offline) && <p role="alert">{t("batch.error")}</p>}
      </article>
      <Batch devices={visible} disabled={disabled || active} />
      <article className="card stack">
        <h3>{t("jobs.history")}</h3>
        <input
          type="search"
          className="input"
          aria-label={t("audit.device")}
          placeholder={t("audit.device")}
          value={search}
          onChange={(e) => find(e.target.value)}
        />
        {jobs.length === 0 && <p className="hint">{t("audit.empty")}</p>}
        {jobs
          .filter(
            (j) =>
              j.state === "running" ||
              j.id.includes(search.trim()) ||
              j.caller?.includes(search.trim()) ||
              j.targets.some((r) => r.code.includes(search.trim())),
          )
          .map((j) => {
            const done = j.targets.filter(
              (r) => r.state !== "queued" && r.state !== "running",
            ).length;
            return (
              <section className="job-row" key={j.id}>
                <div className="filter-bar">
                  <strong>{formatStamp(j.started, lang)}</strong>
                  <span>
                    {j.caller || "HomeTower"} ·{" "}
                    {j.operation
                      ? labelFor(t, "action", j.operation)
                      : t("inspect.title")}
                  </span>
                  <span>{t(stateLabels[j.state])}</span>
                  <code>{j.id}</code>
                  <progress max={j.targets.length} value={done} />
                  {done}/{j.targets.length}
                  {j.state === "running" && (
                    <button
                      disabled={busy}
                      className="btn"
                      onClick={() => void dispatch(j.id)}
                    >
                      {t("batch.stop")}
                    </button>
                  )}
                </div>
                <div className="job-choices">
                  {j.targets.map((r) => (
                    <span key={r.code}>
                      {r.code} · {t(stateLabels[r.state])}{" "}
                      {r.result && labelFor(t, "result", r.result)}
                    </span>
                  ))}
                </div>
              </section>
            );
          })}
      </article>
    </div>
  );
}
