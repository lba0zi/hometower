import { useEffect, useState } from "react";
import { useT, type Translate } from "../i18n";
import { alertHistory, fetchLocalDevices, manageService, updateAlerts } from "../api";
import type { AlertEvent, Alerts, OnboardDevice } from "../types";
import "./watch.css";

function label(key: string, t: Translate) {
  if (key === "disk") return t("readout.disk");
  if (key === "memory") return t("readout.memory");
  if (key === "temp") return t("readout.temp");
  if (key === "battery") return t("inspect.battery");
  if (key === "link") return t("alarm.link");
  return key
    .replace(/^disk:/, t("readout.disk") + " ")
    .replace(/^service:/, t("svc.title") + " ")
    .replace(/^cpu$/, "CPU");
}
function describe(e: AlertEvent, t: Translate) {
  if (e.key === "link") return t(e.raised ? "watch.offline" : "watch.online");
  const unit = e.key === "temp" ? "°C" : "%";
  return [
    label(e.key, t),
    e.limit && !e.key.startsWith("service:") ? e.value.toFixed(1) + unit + " / " + e.limit + unit : "",
    t(e.raised ? "alarm.high" : "alarm.normal"),
  ].join(" ");
}
function notify(ds: OnboardDevice[], t: Translate) {
  for (const d of ds) {
    const a = d.inspectionCard?.alerts,
      e = a?.events?.[0];
    if (!a?.unread || !e || e.muted || a.rules.maintenance || (a.muteUntil ?? 0) > Date.now()) continue;
    const k = "ht.lastAlert." + d.id;
    try {
      if (localStorage.getItem(k) === e.id) continue;
      new Notification("HomeTower · " + d.code, {
        body: t(e.raised ? "alarm.high" : "alarm.normal") + " · " + a.unread,
        tag: k,
      });
      localStorage.setItem(k, e.id);
    } catch {
      /* In-app alerts remain available without desktop permissions. */
    }
  }
}
function level(e: AlertEvent, t: Translate) {
  if (!e.raised) return t("alarm.normal");
  return t(e.level === "critical" ? "m2.critical" : "m2.warning");
}

function AlertCenter({ devices }: { devices: OnboardDevice[] }) {
  const t = useT();
  const [open, show] = useState(false);
  const [filter, choose] = useState("");
  const [device, select] = useState("");
  const [rows, set] = useState<Awaited<ReturnType<typeof alertHistory>>>();
  const [failed, fail] = useState(false);
  const [revision, refresh] = useState(0);
  const latest = devices.map((d) => d.inspectionCard?.alerts?.events?.[0]?.id).join("|");
  useEffect(() => {
    if (!open) return;
    let active = true;
    void alertHistory()
      .then((events) => {
        if (active) {
          set(events);
          fail(false);
        }
      })
      .catch(() => {
        if (active) fail(true);
      });
    return () => {
      active = false;
    };
  }, [latest, open, revision]);
  const names = new Map(
    devices
      .filter((d) => !d.paused && d.inspectionCard && !d.inspectionCard.stopped)
      .map((d) => [d.id, d.alias || d.code]),
  );
  const visible = rows?.filter(
    (r) =>
      names.has(r.device) &&
      (!device || device === r.device) &&
      (!filter || (r.level ?? (r.raised ? "warning" : "recovered")) === filter),
  );
  return (
    <div className="ht-watch ht-center">
      <button type="button" className="btn btn-sm" aria-expanded={open} onClick={() => show(!open)}>
        {t("m2.center")} · {devices.reduce((n, d) => n + (d.inspectionCard?.alerts?.unread ?? 0), 0)}{" "}
        {open ? "▴" : "▾"}
      </button>
      {open && (
        <>
          <div className="btn-row">
            <select
              className="input"
              aria-label={t("m2.center")}
              value={device}
              onChange={(e) => select(e.target.value)}
            >
              <option value="">{t("m2.all")}</option>
              {Array.from(names, ([id, name]) => (
                <option value={id} key={id}>
                  {name}
                </option>
              ))}
            </select>
            <select
              className="input"
              aria-label={t("alarm.title")}
              value={filter}
              onChange={(e) => choose(e.target.value)}
            >
              <option value="">{t("m2.all")}</option>
              <option value="critical">{t("m2.critical")}</option>
              <option value="warning">{t("m2.warning")}</option>
              <option value="recovered">{t("alarm.normal")}</option>
            </select>
            <button className="btn btn-sm" type="button" onClick={() => refresh(revision + 1)}>
              {t("topbar.refresh")}
            </button>
          </div>
          {failed ? (
            <p role="alert">{t("history.error")}</p>
          ) : !visible ? (
            <p>{t("common.loading")}</p>
          ) : (
            <div className="ht-feed">
              {visible.length === 0 && <p>{t("detail.history.empty")}</p>}
              {visible.map((e) => (
                <div key={e.id} data-high={e.raised} data-level={e.level}>
                  <time>{new Date(e.at).toLocaleString()}</time> · <strong>{level(e, t)}</strong> ·{" "}
                  <a href={"?device=" + encodeURIComponent(e.device) + "#alerts"}>{names.get(e.device)}</a> ·{" "}
                  {describe(e, t)} {e.muted ? " ◌" : ""}
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}

const opt = "ht.desktopAlerts";
export function AlertStrip({ devices }: { devices: OnboardDevice[] }) {
  const t = useT();
  useEffect(() => {
    function enabled() {
      return (
        typeof Notification !== "undefined" &&
        Notification.permission === "granted" &&
        localStorage.getItem(opt) === "1"
      );
    }
    if (enabled()) notify(devices, t);
    const timer = setInterval(() => {
      if (document.hidden && enabled())
        void fetchLocalDevices()
          .then((ds) => {
            if (enabled()) notify(ds, t);
          })
          .catch(() => {});
    }, 30000);
    return () => clearInterval(timer);
  }, [devices, t]);
  const alarms = devices.filter((d) => d.inspectionCard?.alerts);
  return (
    <>
      {devices.some((d) => d.inspectionCard && !d.inspectionCard.stopped) && <AlertCenter devices={devices} />}
      {alarms.length ? (
        <aside className="ht-alarms" aria-live="polite">
          {alarms.map((d) => {
            const a = d.inspectionCard!.alerts!;
            return (
              <a key={d.id} href={"?device=" + encodeURIComponent(d.id) + "#alerts"}>
                <bdi>{d.alias || d.code}</bdi> · {t("alarm.title")} {a.unread} ·{" "}
                {a.error
                  ? t("code.error")
                  : Object.keys(a.active).length
                    ? Object.keys(a.active)
                        .map((k) => label(k, t))
                        .join(", ")
                    : t("alarm.normal")}
              </a>
            );
          })}
        </aside>
      ) : null}
    </>
  );
}
export function MonitorPanel({
  id,
  version,
  alerts: a,
  busy,
  act,
}: {
  id: string;
  version: string;
  alerts: Alerts;
  busy: boolean;
  act: (run: () => Promise<unknown>) => Promise<void>;
}) {
  const t = useT();
  const [rules, set] = useState(a.rules);
  const muted = (a.muteUntil ?? 0) > Date.now();
  const dirty = JSON.stringify(rules) !== JSON.stringify(a.rules);
  const reduced = (rules.days ?? 30) < (a.rules.days ?? 30);
  const [consent, allow] = useState(false);
  const [desktop, toggle] = useState(
    () =>
      typeof Notification !== "undefined" &&
      Notification.permission === "granted" &&
      localStorage.getItem(opt) === "1",
  );
  const [error, report] = useState(false);
  const [confirm, ask] = useState(false);
  const [open, show] = useState(location.hash === "#alerts");
  useEffect(() => {
    if (location.hash !== "#alerts") return;
    const frame = requestAnimationFrame(() =>
      document.getElementById("alerts")?.scrollIntoView({ block: "start" }),
    );
    return () => cancelAnimationFrame(frame);
  }, []);
  async function change(action: string) {
    report(false);
    try {
      await act(() =>
        updateAlerts(id, {
          action,
          confirmPrune: reduced && consent,
          version,
          revision: a.revision,
          rules,
          latest: a.events[0]?.id,
        }),
      );
    } catch {
      report(true);
    }
  }
  async function desktopChange() {
    try {
      if (!desktop && (await Notification.requestPermission()) !== "granted") {
        report(true);
        return;
      }
      localStorage.setItem(opt, desktop ? "0" : "1");
      toggle(!desktop);
      report(false);
    } catch {
      report(true);
    }
  }
  return (
    <>
      <section id="alerts" className="wizard-block ht-watch">
        <div className="svc-head">
          <h4 className="block-title">
            {t("m2.asset")} / {t("alarm.title")} · {a.unread || 0}
          </h4>
          <button className="btn btn-sm" type="button" aria-expanded={open} onClick={() => show(!open)}>
            {open ? t("common.close") : t("alarm.rules")}
          </button>
        </div>
        {(error || a.error) && <p role="alert">{t("vault.panel.error")}</p>}
        {open && !a.error && (
          <>
            <p className="hint">{t("alarm.help")}</p>
            <fieldset disabled={busy}>
              <div className="ht-rules">
                {(["asset", "tags", "memo"] as const).map((k) => (
                  <label key={k}>
                    {t(k === "memo" ? "disc.note" : k === "asset" ? "m2.asset" : "m2.tags")}
                    <input
                      type="text"
                      className="input"
                      maxLength={k === "memo" ? 500 : k === "asset" ? 64 : 128}
                      value={rules[k] ?? ""}
                      onChange={(e) => set({ ...rules, [k]: e.target.value })}
                    />
                  </label>
                ))}
              </div>
              <div className="ht-rules">
                <label>
                  {t("m2.delay")}
                  <input
                    type="number"
                    min={0}
                    max={1440}
                    className="input"
                    value={rules.delay ?? 0}
                    onChange={(e) => set({ ...rules, delay: Number(e.target.value) })}
                  />
                </label>
                <label>
                  {t("m2.days")}
                  <input
                    type="number"
                    min={1}
                    max={30}
                    className="input"
                    value={rules.days || ""}
                    placeholder="30"
                    onChange={(e) => {
                      allow(false);
                      set({ ...rules, days: Number(e.target.value) || 30 });
                    }}
                  />
                </label>
                {(["cpu", "memory", "temp", "disk", "battery"] as const).map((k) => (
                  <label key={k}>
                    {label(k, t)} {k === "battery" ? "≤" : "≥"} {k === "temp" ? "°C" : "%"}
                    <input
                      className="input"
                      type="number"
                      min={0}
                      max={k === "temp" ? 150 : 100}
                      value={rules[k] || ""}
                      placeholder="—"
                      onChange={(e) => set({ ...rules, [k]: Number(e.target.value) })}
                    />
                  </label>
                ))}
              </div>
              <div className="btn-row">
                {reduced && (
                  <label>
                    <input type="checkbox" checked={consent} onChange={(e) => allow(e.target.checked)} />{" "}
                    {t("m2.retention")}
                  </label>
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={dirty}
                  onClick={() => change(muted ? "unmute" : "mute")}
                >
                  {t(muted ? "m2.unmute" : "m2.mute")}
                </button>
                <label>
                  <input
                    type="checkbox"
                    checked={!!rules.maintenance}
                    onChange={(e) => set({ ...rules, maintenance: e.target.checked })}
                  />{" "}
                  {t("m2.maintenance")}
                </label>
                {(a.hookAvailable || rules.webhook) && (
                  <label>
                    <input
                      type="checkbox"
                      checked={!!rules.webhook}
                      onChange={(e) => set({ ...rules, webhook: e.target.checked })}
                    />{" "}
                    HTTPS Webhook
                  </label>
                )}
                {(["link", "services"] as const).map((k) => (
                  <label key={k}>
                    <input
                      type="checkbox"
                      checked={rules[k]}
                      onChange={() => set({ ...rules, [k]: !rules[k] })}
                    />
                    {t(k === "link" ? "alarm.link" : "svc.title")}
                  </label>
                ))}
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={
                    !dirty ||
                    (reduced && !consent) ||
                    Object.entries(rules).some(
                      ([key, n]) =>
                        typeof n === "number" &&
                        (!Number.isInteger(n) ||
                          n < 0 ||
                          n > (key === "temp" ? 150 : key === "delay" ? 1440 : key === "days" ? 30 : 100)),
                    )
                  }
                  onClick={() => change("save")}
                >
                  {t("inspect.save")}
                </button>
              </div>
            </fieldset>
            {typeof Notification !== "undefined" && (
              <label>
                <input type="checkbox" checked={desktop} onChange={desktopChange} />
                {t("alarm.desktop")}
              </label>
            )}
            <p>
              {t("alarm.high")} ·{" "}
              {Object.keys(a.active)
                .map((k) => label(k, t))
                .join(" · ") || "—"}
            </p>
            {a.events.length > 0 && (
              <>
                <div className="btn-row">
                  <button
                    type="button"
                    disabled={busy || dirty || !a.unread}
                    className="btn btn-sm"
                    onClick={() => change("ack")}
                  >
                    {t("alarm.ack")}
                  </button>
                  <button
                    type="button"
                    disabled={busy || dirty}
                    className="btn btn-sm"
                    onClick={() => (confirm ? change("clear") : ask(true))}
                  >
                    {t(confirm ? "svc.confirm" : "alarm.clear")}
                  </button>
                  {confirm && (
                    <button type="button" className="btn btn-sm" onClick={() => ask(false)}>
                      {t("common.cancel")}
                    </button>
                  )}
                </div>
                <div className="ht-feed">
                  {a.events.map((e) => (
                    <div key={e.id} data-high={e.raised} data-level={e.level}>
                      <time>{new Date(e.at).toLocaleString()}</time> <strong>{level(e, t)}</strong> ·{" "}
                      <bdi>{describe(e, t)}</bdi>
                    </div>
                  ))}
                </div>
              </>
            )}
          </>
        )}
      </section>
      <Hardware id={id} version={version} busy={busy} />
    </>
  );
}

function Hardware({ id, version, busy }: { id: string; version: string; busy: boolean }) {
  const t = useT();
  const [data, set] = useState<Record<string, string[]>>();
  const [loading, wait] = useState(false);
  const [error, report] = useState(false);
  const [query, search] = useState("");
  const [stamp, at] = useState("");
  async function read() {
    wait(true);
    report(false);
    set(undefined);
    try {
      const r = await manageService(id, version, "inventory", "");
      if (!r.inventory) throw Error();
      set(r.inventory);
      at(new Date().toLocaleString());
    } catch {
      report(true);
    } finally {
      wait(false);
    }
  }
  return (
    <section className="wizard-block ht-watch ht-hardware">
      <div className="svc-head">
        <h4 className="block-title">{t("hw.title")}</h4>
        <div className="btn-row">
          <button type="button" disabled={busy || loading} className="btn btn-sm" onClick={read}>
            {t(loading ? "svc.working" : "topbar.refresh")}
          </button>
          {data && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                set(undefined);
                search("");
              }}
            >
              {t("common.close")}
            </button>
          )}
        </div>
      </div>
      {error && <p role="alert">{t("vault.panel.error")}</p>}
      {data && (
        <>
          <p className="hint">{stamp}</p>
          <div className="ht-rules">
            {[
              ["SYS", data.model],
              ["OS", data.release],
              ["Kernel", data.kernel],
              [t("m2.boot"), data.boot && [new Date(Number(data.boot[0]) * 1000).toLocaleString()]],
              [
                t("m2.uptime"),
                data.uptime && [(Number(data.uptime[0]) / 3600).toFixed(1) + " " + t("history.h")],
              ],
              [t("m2.tools"), data.cap && [data.cap.join(" · ")]],
              ["CPU", data.cpu],
              ["ISA", data.arch],
              ["CPU ×", data.cores],
              ["RAM", data.ram],
              ["SWAP", data.swap],
            ].map(([k, v]) => (
              <div key={String(k)}>
                <small>{k}</small>
                <br />
                <bdi>
                  {v && (k === "RAM" || k === "SWAP")
                    ? (Number(v[0]) / 1024).toFixed(0) + " MiB"
                    : (v?.[0] ?? "—")}
                </bdi>
              </div>
            ))}
          </div>
          <h5>{t("readout.disk")}</h5>
          {data.block?.map((row, i) => {
            const [name, size, ...model] = row.split(" ");
            return (
              <div key={i}>
                {name} · {(Number(size) / 2097152).toFixed(2)} GiB · {model.join(" ")}
              </div>
            );
          }) ?? "—"}
          <h5>{t("hw.net")}</h5>
          {data.nic?.map((row, i) => {
            const [name, state, mtu] = row.split(" ");
            const sample = (k: string) => data[k]?.find((s) => s.startsWith(name + " "))?.split(" ");
            const rate = (j: number) => {
              const n = Number(sample("after")?.[j]) - Number(sample("before")?.[j]);
              return n >= 0 ? (n / 1024).toFixed(1) + " KiB/s" : "—";
            };
            return (
              <div className="ht-link" key={i}>
                <strong>
                  {name} · {state} · MTU {mtu}
                </strong>
                <span>
                  ↓ {rate(1)}　↑ {rate(2)}
                </span>
                <bdi>
                  {data.addr
                    ?.filter((s) => s.startsWith(name + " ") || s.startsWith(name + "@"))
                    .map((s) => s.split(" ")[1])
                    .join(" · ")}
                </bdi>
              </div>
            );
          }) ?? "—"}
          <h5>
            {t("hw.socket")} · TCP / UDP {data.socket?.length === 129 ? "128+" : (data.socket?.length ?? "—")}
          </h5>
          {data.socket && (
            <>
              <input
                className="input"
                aria-label={t("hw.socket")}
                placeholder="IP / TCP / UDP / LISTEN"
                value={query}
                onChange={(e) => search(e.target.value)}
              />
              <div className="ht-feed">
                {data.socket
                  .slice(0, 128)
                  .filter((r) => r.toLowerCase().includes(query.toLowerCase()))
                  .map((r, i) => {
                    const [proto, local, peer, state] = r.split(" ");
                    return (
                      <div key={i}>
                        <bdi>
                          {proto} · {local} → {peer} · {state}
                        </bdi>
                      </div>
                    );
                  })}
              </div>
            </>
          )}
        </>
      )}
    </section>
  );
}
