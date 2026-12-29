import { useEffect, useRef, useState } from "react";
import { fetchTeam, applyTeam, type TeamData } from "../api";
import type { AgentClient, AgentGrant, OnboardDevice, Action } from "../types";
import { useT } from "../i18n";
import { labelFor } from "./CodeLabel";
import "./team.css";

const operations: Action[] = [
  "device_profile",
  "system_health",
  "disk_usage",
  "service_health",
];
const durations = ["ask", "hour", "day"] as const;
type Mode = (typeof durations)[number];
type Template = { name: string; actions: Action[]; mode: Mode };
const storage = "ht.readTemplates.v1";
function saved(): Template[] {
  try {
    const value = JSON.parse(localStorage.getItem(storage) ?? "[]");
    return Array.isArray(value)
      ? value
          .filter(
            (x) =>
              x &&
              typeof x.name === "string" &&
              x.name.length <= 32 &&
              durations.includes(x.mode) &&
              Array.isArray(x.actions) &&
              x.actions.length > 0 &&
              x.actions.every((op: Action) => operations.includes(op)),
          )
          .slice(0, 12)
      : [];
  } catch {
    return [];
  }
}
type Review = {
  action: "approve" | "deny" | "batch";
  version: string;
  client: string;
  devices: string[];
  operations: string[];
  mode: Mode;
  id?: string;
};
export default function Team({
  clients,
  devices,
  grants,
  busy,
  refresh,
}: {
  clients: AgentClient[];
  devices: OnboardDevice[];
  grants: AgentGrant[];
  busy: boolean;
  refresh: () => Promise<boolean>;
}) {
  const t = useT();
  const purpose = (id?: string) => {
    const code = data?.pending.find(p => p.id === id)?.purpose;
    return code ? t(`team.purpose.${code}`) : t("team.purpose.none");
  };
  const [data, show] = useState<TeamData>();
  const [failed, fail] = useState(false);
  const [saving, wait] = useState(false);
  const seq = useRef(0);
  const lock = useRef(false);
  const [client, pick] = useState("");
  const [ids, select] = useState<string[]>([]);
  const [ops, choose] = useState<Action[]>(["device_profile"]);
  const [mode, duration] = useState<Mode>("ask");
  const [templates, save] = useState(saved);
  const [name, type] = useState("");
  const [review, stage] = useState<Review>();
  const [message, report] = useState("");
  const active = clients.filter((c) => !c.paused && !c.revoked);
  const eligible = devices.filter((d) => !d.paused && d.adoption === "managed");
  const clientName = (id: string) => {
    const c = clients.find((x) => x.id === id);
    return c ? c.displayName + " · " + c.code : "—";
  };
  const deviceName = (id: string) => {
    const d = devices.find((x) => x.id === id);
    return d ? d.alias + " · " + d.code : "—";
  };
  const missing = (id: string, c: string, actions: string[]) =>
    actions.filter(
      (op) =>
        !grants.some(
          (g) =>
            !g.revoked &&
            g.clientId === c &&
            g.deviceId === id &&
            g.actions.includes(op as Action),
        ),
    );
  const groups = [...new Set(eligible.map(d=>d.group).filter(Boolean))].sort();
  const targets = ids.filter((id) => missing(id, client, ops).length);
  const label = (op: string) => labelFor(t, "action", op);
  const allowed = (id: string) =>
    eligible.some(
      (d) =>
        d.id === id &&
        (!ops.includes("system_health") ||
          (d.osFamily === "linux" && d.protocol === "ssh")),
    );
  async function load() {
    const n = ++seq.current;
    try {
      const v = await fetchTeam();
      if (seq.current === n) {
        show(v);
        fail(false);
      }
    } catch {
      if (seq.current === n) fail(true);
    }
  }
  useEffect(() => {
    void load();
    const timer = setInterval(() => {
      if (!document.hidden) void load();
    }, 15000);
    return () => {
      clearInterval(timer);
      seq.current++;
    };
  }, []);
  function store(next: Template[]) {
    try {
      localStorage.setItem(storage, JSON.stringify(next));
      save(next);
      type("");
    } catch {
      report(t("vault.panel.error"));
    }
  }
  async function submit() {
    if (!review || busy || lock.current || review.version !== data?.version)
      return;
    lock.current = true;
    wait(true);
    report("");
    try {
      const r = await applyTeam(review);
      report(
        review.action === "deny"
          ? t("appr.decision.denied")
          : t("fleet.saved", { count: r.changed }),
      );
      select([]);
      await refresh();
    } catch {
      report(t("vault.panel.error"));
    } finally {
      stage(undefined);
      await load();
      wait(false);
      lock.current = false;
    }
  }
  const stale =
    review &&
    (review.version !== data?.version ||
      !active.some((c) => c.id === review.client) ||
      !review.devices.every((id) => eligible.some((d) => d.id === id)) ||
      (review.id && !data?.pending.some((p) => p.id === review.id)));
  return (
    <article className="card ht-team" id="team">
      <div className="svc-head">
        <h3 className="card-title">{t("team.title")}</h3>
        <button
          className="btn btn-sm"
          type="button"
          onClick={async () => {
            await refresh();
            await load();
          }}
          disabled={saving || busy}
        >
          {t("topbar.refresh")}
        </button>
      </div>
      {(failed || stale) && <p role="alert">{t("vault.panel.error")}</p>}
      {message && <p role="status">{message}</p>}
      {data && (
        <>
          <h4>
            {t("team.requests")} · {data.pending.length}
          </h4>
          {data.pending.map((p) => (
            <div className="team-line" key={p.id}>
              <strong>
                {clientName(p.client)} → {deviceName(p.device)}
              </strong>
              <span>
                {label(p.operation)} · {purpose(p.id)} ·{" "}
                {t("access.until", {
                  time: new Date(p.expires).toLocaleString(),
                })}
              </span>
              <div className="btn-row">
                {(["deny", "approve"] as const).map((action) => (
                  <button
                    key={action}
                    className="btn btn-sm"
                    type="button"
                    disabled={busy || saving || !!review || failed}
                    onClick={() => {
                      report("");
                      stage({
                        action,
                        id: p.id,
                        version: data.version,
                        client: p.client,
                        devices: [p.device],
                        operations: [p.operation],
                        mode: "ask",
                      });
                    }}
                  >
                    {t(action === "approve" ? "appr.approve" : "appr.deny")}
                  </button>
                ))}
              </div>
            </div>
          ))}
          {review ? (
            <div className="cmd-review" role="group">
              <strong>
                {t(
                  review.action === "deny"
                    ? "appr.deny"
                    : review.action === "approve"
                      ? "appr.approve"
                      : "team.batch",
                )}{" "}
                · {clientName(review.client)}
              </strong>
              {review.id && <p>{purpose(review.id)}</p>}
              {review.devices.map((id) => (
                <p key={id}>
                  {deviceName(id)} →{" "}
                  {missing(id, review.client, review.operations)
                    .map(
                      (op) =>
                        label(op) +
                        " (" +
                        t(
                          op === "service_health"
                            ? "access.ask"
                            : `access.${review.mode}`,
                        ) +
                        ")",
                    )
                    .join(" · ")}
                </p>
              ))}
              {review.action !== "deny" && (
                <>
                  <p>{t("team.guard")}</p>
                  {review.operations.includes("command_run") && (
                    <p>{t("cmd.share")}</p>
                  )}
                  {review.operations.includes("config_update") && (
                    <p>{t("access.write")}</p>
                  )}
                  <p>{t("grant.sub")}</p>
                </>
              )}
              <div className="btn-row">
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={saving}
                  onClick={() => stage(undefined)}
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={!!stale || saving || failed || busy}
                  onClick={submit}
                >
                  {t("svc.confirm")}
                </button>
              </div>
            </div>
          ) : (
            <>
              <h4>{t("team.batch")}</h4>
              <p className="hint">{t("team.guard")}</p>
              <fieldset disabled={busy || saving || failed}>
                <div className="team-line">
                  <label>
                    {t("grant.client")}{" "}
                    <select
                      className="input"
                      value={client}
                      onChange={(e) => {
                        pick(e.target.value);
                        select([]);
                      }}
                    >
                      <option value="">{t("grant.choose")}</option>
                      {active.map((c) => (
                        <option key={c.id} value={c.id}>
                          {clientName(c.id)}
                        </option>
                      ))}
                    </select>
                  </label>
                  <select
                    className="input"
                    aria-label={t("grant.policy")}
                    value={mode}
                    onChange={(e) => duration(e.target.value as Mode)}
                  >
                    {durations.map((m) => (
                      <option key={m} value={m}>
                        {t(`access.${m}`)}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="team-line">
                  {operations.map((op) => (
                    <label key={op}>
                      <input
                        type="checkbox"
                        checked={ops.includes(op)}
                        onChange={() => {
                          select([]);
                          choose(
                            ops.includes(op)
                              ? ops.filter((x) => x !== op)
                              : [...ops, op],
                          );
                        }}
                      />
                      {label(op)}
                    </label>
                  ))}
                </div>
                <div className="team-line">
                  <input
                    className="input"
                    placeholder={t("team.template")}
                    aria-label={t("team.template")}
                    maxLength={32}
                    value={name}
                    onChange={(e) => type(e.target.value)}
                  />
                  <button
                    className="btn btn-sm"
                    type="button"
                    disabled={
                      !ops.length ||
                      !name.trim() ||
                      templates.length >= 12 ||
                      templates.some((s) => s.name === name.trim())
                    }
                    onClick={() =>
                      store([
                        ...templates,
                        { actions: ops, mode, name: name.trim() },
                      ])
                    }
                  >
                    {t("team.save")}
                  </button>
                </div>
                {templates.map((row) => (
                  <div className="team-line" key={row.name}>
                    <button
                      className="btn btn-sm"
                      type="button"
                      onClick={() => {
                        choose(row.actions);
                        duration(row.mode);
                        select([]);
                      }}
                    >
                      {row.name}
                    </button>
                    <span>
                      {row.actions.map(label).join(" · ")} /{" "}
                      {t(`access.${row.mode}`)}
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => store(templates.filter((x) => x !== row))}
                    >
                      {t("files.delete")}
                    </button>
                  </div>
                ))}
                <div className="team-line">
                  {groups.length>0 && <small>{t("team.snapshot")}</small>}
                  {groups.map(group=>{
                    const members=eligible.filter(d=>d.group===group && allowed(d.id));
                    return <button className="btn btn-sm" type="button" key={group}
                      disabled={!client || members.length===0 || members.length>50}
                      onClick={()=>select(members.map(d=>d.id))}>{group} · {members.length}</button>;
                  })}
                </div>
                <div className="team-line">
                  {eligible.map((d) => (
                    <label key={d.id}>
                      <input
                        type="checkbox"
                        checked={ids.includes(d.id)}
                        disabled={
                          !client ||
                          !allowed(d.id) ||
                          (!ids.includes(d.id) && ids.length >= 50)
                        }
                        onChange={() =>
                          select(
                            ids.includes(d.id)
                              ? ids.filter((id) => id !== d.id)
                              : [...ids, d.id],
                          )
                        }
                      />
                      {deviceName(d.id)}
                    </label>
                  ))}
                </div>
                <button
                  className="btn btn-sm"
                  type="button"
                  disabled={
                    !active.some((c) => c.id === client) ||
                    !targets.length ||
                    !ids.every(allowed)
                  }
                  onClick={() => {
                    report("");
                    stage({
                      version: data.version,
                      client,
                      operations: ops,
                      devices: targets,
                      mode,
                      action: "batch",
                    });
                  }}
                >
                  {t("team.review")} · {targets.length}
                </button>
              </fieldset>
            </>
          )}
          <h4>{t("team.stats")}</h4>
          <p className="hint">{t("team.legend")}</p>
          {clients.map((c) => {
            const rows = data.stats.filter((s) => s.client === c.code);
            const total = rows.reduce((n, s) => n + s.total, 0),
              success = rows.reduce((n, s) => n + s.success, 0),
              pending = rows.reduce((n, s) => n + s.pending, 0);
            return (
              <details key={c.id}>
                <summary>
                  {clientName(c.id)}　{total} / {success} / {pending} /{" "}
                  {total
                    ? (((total - success - pending) * 100) / total).toFixed(1) +
                      "%"
                    : "—"}
                </summary>
                {rows.map((s) => (
                  <div key={s.tool} className="team-line">
                    <bdi>{label(s.tool)}</bdi>
                    <span>
                      {s.total} / {s.success} / {s.pending} /{" "}
                      {(
                        ((s.total - s.success - s.pending) * 100) /
                        s.total
                      ).toFixed(1)}
                      %
                    </span>
                    <time>{new Date(s.last).toLocaleString()}</time>
                  </div>
                ))}
              </details>
            );
          })}
        </>
      )}
    </article>
  );
}
