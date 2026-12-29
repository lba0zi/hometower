import { useContext, useEffect, useRef, useState } from "react";
import { fetchLocalStatus } from "../api";
import { SUPPORTED_LANGS, useT, type Lang } from "../i18n";
import type { OnboardDevice, LocalStatus } from "../types";
import type { Tab } from "./Workspace";
import { Preferences } from "./preferences";
import "./settings.css";

type Props = {
  devices: OnboardDevice[];
  openDevice: (device: OnboardDevice) => void;
};

function Welcome({ close }: { close?: () => void }) {
  const t = useT();
  return (
    <section className="ht-guide">
      <div className="ht-settings-head">
        <h3>{t("settings.guide")}</h3>
        {close && (
          <button type="button" className="btn btn-sm" onClick={close}>
            {t("common.close")}
          </button>
        )}
      </div>
      <ol>
        <li>
          <strong>{t("reg.title")}</strong>
          {t("settings.add")}
        </li>
        <li>
          <strong>{t("wiz.hostKey")}</strong>
          {t("settings.verify")}
        </li>
        <li>
          <strong>{t("nav.clients")}</strong>
          {t("settings.grant")}
        </li>
      </ol>
    </section>
  );
}

const guideKey = "ht.gettingStarted";
function firstRun() {
  try {
    return window.localStorage.getItem(guideKey) !== "dismissed";
  } catch {
    return true;
  }
}

function Search({ devices, openDevice, focus = false }: { focus?: boolean } & Props) {
  const t = useT();
  const [q, set] = useState("");
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (focus) input.current?.focus();
  }, [focus]);
  const filter = q.trim().toLocaleLowerCase();
  const matches = devices.filter((d) =>
    [
      d.alias,
      d.address,
      d.group,
      d.platform,
      d.code,
      d.osFamily,
      d.inspectionCard?.tags,
      d.inspectionCard?.asset,
    ].some((v) => v?.toLocaleLowerCase().includes(filter)),
  );
  return (
    <div className="ht-find">
      <input
        type="search"
        className="input"
        ref={input}
        value={q}
        aria-label={t("ui.search")}
        placeholder={t("ui.search")}
        onChange={(e) => set(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && !e.nativeEvent.isComposing && matches.length === 1) openDevice(matches[0]!);
        }}
      />
      <div className="ht-find-results">
        {matches.map((d) => (
          <button type="button" key={d.id} onClick={() => openDevice(d)}>
            <bdi>{d.alias || d.code}</bdi>
            <small>
              <bdi>{d.group}</bdi> {d.code}
            </small>
            <span aria-hidden="true">↗</span>
          </button>
        ))}
        {!matches.length && (
          <p className="hint" role="status">
            {t(devices.length ? "disc.emptyFiltered" : "ld.empty")}
          </p>
        )}
      </div>
    </div>
  );
}

export function GlobalTools({ devices, openDevice, navigate }: Props & { navigate: (tab: Tab) => void }) {
  const t = useT();
  const [open, show] = useState(false);
  const [guide, help] = useState(firstRun);
  const trigger = useRef<HTMLButtonElement>(null);
  const area = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const keys = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || e.repeat) return;
      if (e.key === "Escape" && open && area.current?.contains(document.activeElement)) {
        show(false);
        trigger.current?.focus();
        e.preventDefault();
        return;
      }
      // Leave editor, terminal and credential input shortcuts untouched.
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== "k") return;
      if (document.activeElement?.closest("input,textarea,select,[contenteditable],.xterm,[role=dialog]"))
        return;
      e.preventDefault();
      show(true);
      area.current?.scrollIntoView?.({ block: "center" });
      if (open) area.current?.querySelector("input")?.focus();
    };
    document.addEventListener("keydown", keys);
    return () => document.removeEventListener("keydown", keys);
  }, [open]);
  const links = [
    ["devices", t("nav.home")],
    ["discovery", t("ui.discovery")],
    ["vault", t("nav.clients")],
    ["settings", t("settings.title")],
    ["approvals", t("appr.title")],
    ["tasks", t("jobs.title")],
    ["audit", t("nav.audit")],
    ["safety", t("ui.safety")],
  ] as const;
  return (
    <div className="ht-global" ref={area}>
      <button
        ref={trigger}
        type="button"
        className="btn btn-sm"
        aria-keyshortcuts="Control+k Meta+k"
        aria-expanded={open}
        onClick={() => show(!open)}
      >
        {t("settings.quick")} <kbd>⌘ / Ctrl K</kbd> {open ? "▴" : "▾"}
      </button>
      {open && (
        <section className="ht-palette">
          <Search
            devices={devices}
            focus
            openDevice={(d) => {
              show(false);
              openDevice(d);
            }}
          />
          <div className="ht-links">
            {links.map(([tab, label]) => (
              <button
                key={tab}
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  show(false);
                  navigate(tab);
                }}
              >
                {label} ↗
              </button>
            ))}
          </div>
        </section>
      )}
      {guide && !devices.length && (
        <Welcome
          close={() => {
            help(false);
            try {
              window.localStorage.setItem(guideKey, "dismissed");
            } catch {
              /* Private window */
            }
          }}
        />
      )}
    </div>
  );
}

// Export only the fields shown below. No raw keyring diagnostics, device
// names, identifiers, filesystem paths, network data or authenticated URLs.
function summary(s: LocalStatus) {
  return {
    version: s.buildVersion,
    web: s.webBuilt,
    keyring: s.keyring.available && !s.keyring.locked,
    auditWritable: s.auditWritable,
    emergencyStop: s.emergencyStop,
    discovery: s.discoveryEnabled,
  };
}
function Diagnostics() {
  const t = useT();
  const [data, set] = useState<ReturnType<typeof summary>>();
  const [failed, fail] = useState(false);
  const [loading, wait] = useState(false);
  async function refresh() {
    wait(true);
    fail(false);
    set(undefined);
    try {
      set(summary(await fetchLocalStatus()));
    } catch {
      fail(true);
    } finally {
      wait(false);
    }
  }
  useEffect(() => {
    void refresh();
  }, []);
  function download() {
    if (!data) return;
    const link = document.createElement("a");
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    link.download = "HomeTower-diagnostics.json";
    link.href = url;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <section>
      <div className="ht-settings-head">
        <h3>{t("settings.diagnostics")}</h3>
        <button type="button" className="btn btn-sm" disabled={loading} onClick={refresh}>
          {t("topbar.refresh")}
        </button>
      </div>
      {failed && <p role="alert">{t("code.error")}</p>}
      {loading && <p role="status">{t("common.loading")}</p>}
      {data && (
        <>
          <dl>
            {(
              [
                [t("settings.version"), data.version],
                ["Web", data.web],
                [t("stat.keyring.title"), data.keyring],
                [t("stat.audit.title"), data.auditWritable],
                [t("nav.stop"), data.emergencyStop],
                [t("disc.title"), data.discovery],
              ] as const
            ).map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{typeof v === "boolean" ? t(v ? "stat.policy.on" : "stat.policy.off") : (v ?? "—")}</dd>
              </div>
            ))}
          </dl>
          <p className="hint">{t("settings.local")}</p>
          <button type="button" className="btn btn-sm" onClick={download}>
            {t("m2.export")}
          </button>
        </>
      )}
    </section>
  );
}

export default function Settings(props: Props) {
  const t = useT();
  const prefs = useContext(Preferences);
  return (
    <div className="ht-settings">
      <h2>{t("settings.title")}</h2>
      <div className="ht-settings-grid">
        {prefs && (
          <section>
            <h3>{t("settings.browser")}</h3>
            <label>
              {t("topbar.lang")}
              <select
                className="input"
                value={prefs.language}
                onChange={(e) => prefs.setLanguage(e.target.value as Lang)}
              >
                {SUPPORTED_LANGS.map((lang) => (
                  <option key={lang.code} value={lang.code}>
                    {lang.label}
                  </option>
                ))}
              </select>
            </label>
            <fieldset>
              <legend>{t("topbar.theme")}</legend>
              {(["dark", "light"] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  className="btn btn-sm"
                  aria-pressed={prefs.theme === k}
                  onClick={() => prefs.setTheme(k)}
                >
                  {t(`topbar.theme.${k}`)}
                </button>
              ))}
            </fieldset>
            <fieldset>
              <legend>{t("ui.motion")}</legend>
              {(["off", "calm", "on"] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  className="btn btn-sm"
                  aria-pressed={prefs.motion === k}
                  onClick={() => prefs.setMotion(k)}
                >
                  {t(k === "on" ? "settings.full" : k === "off" ? "settings.still" : "settings.calm")}
                </button>
              ))}
            </fieldset>
          </section>
        )}
        <Diagnostics />
        <section>
          <h3>{t("settings.quick")}</h3>
          <Search {...props} />
        </section>
      </div>
      <Welcome />
    </div>
  );
}
