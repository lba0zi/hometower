import { useEffect, useState } from "react";
import { useT, type Translate } from "../i18n";
import { fetchLocalDevices, manageService, updateAlerts } from "../api";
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
    e.limit && !e.key.startsWith("service:")
      ? e.value.toFixed(1) + unit + " / " + e.limit + unit
      : "",
    t(e.raised ? "alarm.high" : "alarm.normal"),
  ].join(" ");
}
function notify(ds: OnboardDevice[], t: Translate) {
  for (const d of ds) {
    const a = d.inspectionCard?.alerts,
      e = a?.events?.[0];
    if (!a?.unread || !e) continue;
    const k = "ht.lastAlert." + d.id;
    try {
      if (localStorage.getItem(k) === e.id) continue;
      new Notification("HomeTower · " + d.code, {
        body: t("alarm.title") + " · " + a.unread,
        tag: k,
      });
      localStorage.setItem(k, e.id);
    } catch {
      /* In-app alerts remain available without desktop permissions. */
    }
  }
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
  return alarms.length ? (
    <aside className="ht-alarms" aria-live="polite">
      {alarms.map((d) => {
        const a = d.inspectionCard!.alerts!;
        return (
          <a
            key={d.id}
            href={"?device=" + encodeURIComponent(d.id) + "#alerts"}
          >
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
  ) : null;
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
            {t("alarm.title")} · {a.unread || 0}
          </h4>
          <button
            className="btn btn-sm"
            type="button"
            aria-expanded={open}
            onClick={() => show(!open)}
          >
            {open ? t("common.close") : t("alarm.rules")}
          </button>
        </div>
        {(error || a.error) && <p role="alert">{t("vault.panel.error")}</p>}
        {open && !a.error && (
          <>
            <p className="hint">{t("alarm.help")}</p>
            <fieldset disabled={busy}>
              <div className="ht-rules">
                {(["cpu", "memory", "temp", "disk", "battery"] as const).map(
                  (k) => (
                    <label key={k}>
                      {label(k, t)} {k === "battery" ? "≤" : "≥"}{" "}
                      {k === "temp" ? "°C" : "%"}
                      <input
                        className="input"
                        type="number"
                        min={0}
                        max={k === "temp" ? 150 : 100}
                        value={rules[k] || ""}
                        placeholder="—"
                        onChange={(e) =>
                          set({ ...rules, [k]: Number(e.target.value) })
                        }
                      />
                    </label>
                  ),
                )}
              </div>
              <div className="btn-row">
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
                    JSON.stringify(rules) === JSON.stringify(a.rules) ||
                    Object.entries(rules).some(
                      ([key, n]) =>
                        typeof n === "number" &&
                        (!Number.isInteger(n) ||
                          n < 0 ||
                          n > (key === "temp" ? 150 : 100)),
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
                <input
                  type="checkbox"
                  checked={desktop}
                  onChange={desktopChange}
                />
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
                    disabled={busy || !a.unread}
                    className="btn btn-sm"
                    onClick={() => change("ack")}
                  >
                    {t("alarm.ack")}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    className="btn btn-sm"
                    onClick={() => (confirm ? change("clear") : ask(true))}
                  >
                    {t(confirm ? "svc.confirm" : "alarm.clear")}
                  </button>
                  {confirm && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => ask(false)}
                    >
                      {t("common.cancel")}
                    </button>
                  )}
                </div>
                <div className="ht-feed">
                  {a.events.map((e) => (
                    <div key={e.id} data-high={e.raised}>
                      <time>{new Date(e.at).toLocaleString()}</time>{" "}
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

function Hardware({
  id,
  version,
  busy,
}: {
  id: string;
  version: string;
  busy: boolean;
}) {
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
          <button
            type="button"
            disabled={busy || loading}
            className="btn btn-sm"
            onClick={read}
          >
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
              ["OS", data.kernel],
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
                {name} · {(Number(size) / 2097152).toFixed(2)} GiB ·{" "}
                {model.join(" ")}
              </div>
            );
          }) ?? "—"}
          <h5>{t("hw.net")}</h5>
          {data.nic?.map((row, i) => {
            const [name, state, mtu] = row.split(" ");
            const sample = (k: string) =>
              data[k]?.find((s) => s.startsWith(name + " "))?.split(" ");
            const rate = (j: number) => {
              const n =
                Number(sample("after")?.[j]) - Number(sample("before")?.[j]);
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
                    ?.filter(
                      (s) =>
                        s.startsWith(name + " ") || s.startsWith(name + "@"),
                    )
                    .map((s) => s.split(" ")[1])
                    .join(" · ")}
                </bdi>
              </div>
            );
          }) ?? "—"}
          <h5>
            {t("hw.socket")} · TCP / UDP{" "}
            {data.socket?.length === 129
              ? "128+"
              : (data.socket?.length ?? "—")}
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
