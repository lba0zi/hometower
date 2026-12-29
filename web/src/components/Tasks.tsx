import { useEffect, useRef, useState } from "react";
import {
  fetchTasks,
  downloadTaskSnapshot,
  updateTasks,
  type InspectionTask,
  type TaskPlan,
} from "../api";
import type { OnboardDevice } from "../types";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import { PlanInput, type PlanSource } from "./PlanInput";
import { TaskBatch } from "./TaskBatch";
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
  pending = 0,
  review,
  disabled,
}: {
  devices: OnboardDevice[];
  pending?: number;
  review?: () => void;
  disabled: boolean;
}) {
  const t = useT(),
    lang = useLang();
  const [jobs, setJobs] = useState<InspectionTask[]>([]);
  const [plans, setPlans] = useState<TaskPlan[]>([]);
  const [planError, setPlanError] = useState(false);
  const [minutes, setMinutes] = useState(1440);
  const [first, start] = useState("");
  const [notify, setNotify] = useState(false);
  const seen = useRef<Map<string, string> | null>(null);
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
        const { tasks, plans = [], planError } = await fetchTasks();
        if (live) {
          setPlans(plans || []);
          setPlanError(!!planError);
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
  useEffect(() => {
    if (
      notify &&
      seen.current &&
      typeof Notification !== "undefined" &&
      Notification.permission === "granted"
    ) {
      for (const j of jobs) {
        if (j.state === "running" || seen.current.get(j.id) === j.state)
          continue;
        try {
          new Notification("HomeTower · " + t("jobs.title"), {
            tag: j.id,
            body: j.id + " · " + t(stateLabels[j.state]),
          });
        } catch {
          setNotify(false);
          break;
        }
      }
    }
    seen.current = new Map(jobs.map((j) => [j.id, j.state]));
  }, [jobs, notify, t]);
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
  const startAt = first ? new Date(first).getTime() : 0;
  const invalidStart =
    (!minutes && !first) ||
    (!!first && (!Number.isFinite(startAt) || startAt <= Date.now())) ||
    !Number.isInteger(minutes) ||
    minutes < 0 ||
    minutes > 10080 ||
    (minutes > 0 && minutes < 5);
  const describe = (op?: string) =>
    op === "configuration_snapshot"
      ? t("plans.backup")
      : op === "scheduled_command"
        ? t("plans.command")
        : op
          ? labelFor(t, "action", op)
          : t("inspect.title");
  async function download(p: TaskPlan) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    error(false);
    try {
      const { content } = await downloadTaskSnapshot(p.id, p.revision);
      if (typeof content !== "string") throw Error();
      const href = URL.createObjectURL(
        new Blob([content], { type: "application/octet-stream" }),
      );
      const a = document.createElement("a");
      a.href = href;
      a.download = p.id + ".txt";
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(href), 1000);
    } catch {
      error(true);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  async function dispatch(
    action: string,
    id?: string,
    revision?: string,
    source?: PlanSource,
  ) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    error(false);
    try {
      await updateTasks(
        id
          ? { action, id, revision }
          : {
              action,
              ...(action === "schedule" ? { minutes, startAt } : {}),
              operation,
              versions: selection,
              order,
              parallel: source ? 1 : parallel,
              ...source,
              stopOnFailure: halt,
            },
      );
      if (!id) {
        select({});
        start("");
      }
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
      {pending > 0 && review && (
        <button className="btn" onClick={review}>
          {t("tab.pending")} · {pending} ↗
        </button>
      )}
      <article className="card stack">
        <h3>{t("inspect.title")}</h3>
        <div className="filter-bar">
          {(["system_health", "disk_usage", "service_health", ""] as const).map(
            (op, i) => (
              <button
                type="button"
                className="btn btn-sm"
                key={op}
                onClick={() => {
                  choose(op);
                  select({});
                  setMinutes(i === 1 ? 10080 : i === 2 ? 60 : 1440);
                  start("");
                }}
              >
                {op ? labelFor(t, "action", op) : t("inspect.title")} ·{" "}
                {i === 1
                  ? t("plans.weekly")
                  : i === 2
                    ? t("plans.hourly")
                    : t("plans.daily")}
              </button>
            ),
          )}
        </div>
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
            onClick={() => void dispatch("inspect")}
          >
            {t("jobs.run")} · {order.length}/32
          </button>
        </div>
        <fieldset
          className="stack plan-options"
          disabled={busy || disabled || offline || planError}
        >
          <legend>{t("plans.title")}</legend>
          <div className="filter-bar">
            <label>
              {t("plans.first")}{" "}
              <input
                className="input"
                type="datetime-local"
                value={first}
                onChange={(e) => start(e.target.value)}
              />
            </label>
            <label>
              {t("plans.interval")}{" "}
              <input
                className="input"
                type="number"
                min="0"
                max="10080"
                value={Number.isNaN(minutes) ? "" : minutes}
                onChange={(e) => setMinutes(e.target.valueAsNumber)}
              />
            </label>
            <button
              type="button"
              className="btn"
              disabled={
                stale || !order.length || invalidStart || plans.length >= 32
              }
              onClick={() => void dispatch("schedule")}
            >
              {t("plans.create")} · {order.length}
            </button>
          </div>
          <p className="hint">{t("plans.hint")}</p>
          <PlanInput
            key={JSON.stringify([selection, stale])}
            device={
              !stale && order.length === 1
                ? visible.find(
                    (d) => d.id === order[0] && d.osFamily === "linux",
                  )
                : undefined
            }
            interval={setMinutes}
            invalid={invalidStart || plans.length >= 32}
            submit={(source) =>
              void dispatch("schedule", undefined, undefined, source)
            }
          />
        </fieldset>
        {(failed || stale || offline || planError) && (
          <p role="alert">{t("batch.error")}</p>
        )}
      </article>
      <TaskBatch
        key={JSON.stringify([selection, stale])}
        targets={
          stale ? [] : order.map((id) => visible.find((d) => d.id === id)!)
        }
        disabled={disabled || stale || busy || active || offline}
      />
      <article className="card stack">
        <h3>
          {t("plans.title")} · {plans.length}/32
        </h3>
        {typeof Notification !== "undefined" && (
          <label>
            <input
              type="checkbox"
              checked={notify}
              onChange={async (e) => {
                if (!e.target.checked) {
                  setNotify(false);
                  return;
                }
                try {
                  setNotify(
                    (await Notification.requestPermission()) === "granted",
                  );
                } catch {
                  setNotify(false);
                }
              }}
            />{" "}
            {t("plans.notify")}
          </label>
        )}
        {plans.map((p) => {
          const finished =
            p.minutes === 0 &&
            p.paused &&
            new Date(p.next).getTime() <= Date.now();
          return (
            <section className="job-row" key={p.id}>
              <div className="filter-bar">
                <strong>
                  {describe(p.operation)} {p.ref}
                </strong>
                <code>{p.id}</code>
                <span>{p.minutes ? p.minutes + " min" : t("plans.once")}</span>
                <span>
                  {t("jobs.parallel")} · {p.parallel}
                </span>
                {p.stopOnFailure && <span>{t("jobs.stop")}</span>}
              </div>
              <span>
                {p.order
                  .map((id) => devices.find((d) => d.id === id)?.code || "—")
                  .join(" · ")}
              </span>
              <div className="filter-bar">
                <span>
                  {p.stale
                    ? t("plans.stale")
                    : finished
                      ? formatStamp(p.next, lang)
                      : p.paused
                        ? t("disc.status.paused")
                        : t("inspect.next", {
                            time: formatStamp(p.next, lang),
                          })}
                </span>
                <span>
                  {t("batch.skip")} · {p.skipped}
                </span>
                {p.latest && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy || offline || disabled}
                    onClick={() => void download(p)}
                  >
                    {t("files.download")} · {formatStamp(p.latest, lang)}
                  </button>
                )}
                {!p.stale && !finished && (
                  <button
                    className="btn btn-sm"
                    disabled={busy || offline || (p.paused && disabled)}
                    onClick={() =>
                      void dispatch(
                        p.paused ? "resume" : "pause",
                        p.id,
                        p.revision,
                      )
                    }
                  >
                    {p.paused ? t("plans.resume") : t("plans.pause")}
                  </button>
                )}
                <button
                  className="btn btn-sm"
                  disabled={busy || offline}
                  onClick={() => {
                    if (!p.latest || window.confirm(t("plans.purge")))
                      void dispatch("remove", p.id, p.revision);
                  }}
                >
                  {t("files.delete")}
                </button>
              </div>
            </section>
          );
        })}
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
              j.planId?.includes(search.trim()) ||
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
                    {j.caller || "HomeTower"} · {describe(j.operation)}
                  </span>
                  <span>{t(stateLabels[j.state])}</span>
                  <code>{j.id}</code>
                  {j.planId && <code>{j.planId}</code>}
                  <progress max={j.targets.length} value={done} />
                  {done}/{j.targets.length}
                  {j.state === "running" && (
                    <button
                      disabled={busy}
                      className="btn"
                      onClick={() => void dispatch("cancel", j.id)}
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
