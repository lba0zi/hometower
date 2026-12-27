import { useState } from "react";
import { refreshInspection, saveInspection } from "../api";
import { formatStamp } from "../format";
import { useLang, useT } from "../i18n";
import type { DevicePolicy, InspectionMode, InspectionSettings, InspectionView, Observation, OnboardDevice } from "../types";
import { labelFor } from "./CodeLabel";
import "./inspection.css";

const modes: InspectionMode[] = ["manual", "eco", "balanced", "realtime", "custom"];
const intervals = ["systemSeconds", "diskSeconds", "serviceSeconds"] as const;
const presets = { manual: [0, 0, 0], eco: [1800, 3600, 1800], balanced: [300, 1800, 600], realtime: [30, 300, 60] } as const;

type Props = {
  view: InspectionView;
  device: OnboardDevice;
  policy?: DevicePolicy;
  busy: boolean;
  act: (run: () => Promise<unknown>) => Promise<void>;
};

function Reading({ item }: { item: Observation }) {
  const t = useT();
  const lang = useLang();
  const { health, volumes, service } = item.data ?? {};
  return <li>
    <span className="inspection-source">
      <bdi>{item.service ?? labelFor(t, "action", item.action)}</bdi>
      {item.sampledAtUnixMs && <small>{formatStamp(new Date(item.sampledAtUnixMs).toISOString(), lang)}{item.cached && " · " + t("inspect.cache")}</small>}
    </span>
    <span className="inspection-value">
      {item.resultCode !== "ok" && <span className="chip stop">{labelFor(t, "result", item.resultCode)}</span>}
      {health && <>
        <span>CPU {health.cpuBusyPercent}%</span>
        {health.memoryAvailableKiB !== undefined && health.memoryTotalKiB > 0 &&
          <span>RAM {Math.round(100 * (1 - health.memoryAvailableKiB / health.memoryTotalKiB))}%</span>}
        {health.batteryPercent !== undefined && <span>{t("inspect.battery")} {health.batteryPercent}%</span>}
      </>}
      {volumes?.map((v, index) => <span key={index}>{v.mount} {v.usedPercent}%</span>)}
      {service && <span className={service.state === "active" ? "chip ok" : "chip warn"}>{labelFor(t, "service", service.state)}</span>}
    </span>
  </li>;
}

export default function InspectionPanel({ device, view, policy, busy, act }: Props) {
  const t = useT();
  const lang = useLang();
  const [draft, setDraft] = useState<InspectionSettings | null>(null);
  const [error, setError] = useState(false);
  const cfg = draft ?? view.settings;
  const linux = device.osFamily === "linux";
  const selected = [linux, cfg.disk, cfg.services.length > 0];
  const locked = busy || view.running;
  const custom = cfg.mode === "custom";
  const invalid = custom && intervals.some((k, i) => selected[i] &&
    (!Number.isInteger(cfg[k]) || cfg[k] < 30 || cfg[k] > 86400));
  const noScope = !selected.some(Boolean);
  const patch = (changes: Partial<InspectionSettings>) => {
    setError(false);
    setDraft({ ...cfg, ...changes });
  };
  const changeMode = (mode: InspectionMode) => {
    const values = mode === "custom" ? intervals.map((k, i) => cfg[k] || presets.balanced[i]) : presets[mode];
    patch({ mode, systemSeconds: values[0], diskSeconds: values[1], serviceSeconds: values[2] });
  };
  const submit = async (save: boolean) => {
    setError(false);
    try {
      if (save) {
        const settings = { ...cfg };
        intervals.forEach((key, index) => { if (!selected[index]) settings[key] = 0; });
        await act(() => saveInspection(device.id, view.version, settings));
        setDraft(null);
      } else {
        await act(() => refreshInspection(device.id, view.version));
      }
    } catch { setError(true); }
  };
  const labels = [t("inspect.system"), t("dev.volumes"), t("dev.services")];
  const automatic = view.settings.mode !== "manual";
  const cadence = cfg.mode === "custom" ? null : presets[cfg.mode];
  const duration = (seconds: number) => seconds % 60
    ? t("inspect.seconds", { count: seconds })
    : new Intl.NumberFormat(lang, { style: "unit", unit: "minute", unitDisplay: "long" }).format(seconds / 60);
  return <section className="wizard-block inspections" aria-label={t("inspect.title")}>
    <div className="inspection-head">
      <svg className="inspection-signal" viewBox="0 0 52 32" aria-hidden="true">
        <path d="M1 7H14M1 13H9M1 19H9M1 25H14M38 7H51M43 13H51M43 19H51M38 25H51"
          stroke="currentColor" strokeWidth="2" />
        <path d="M8 16H18L22 10L26 26L31 5L35 16H44" fill="none" stroke="currentColor" strokeWidth="2.5" />
        <circle cx="46" cy="16" r="2.5" fill="var(--signal)" />
      </svg>
      <div className="inspection-caption">
        <h4 className="block-title">{t("inspect.title")} · {t(`inspect.${view.settings.mode}`)}</h4>
        <span className="hint" role="status">{view.stopped ? t("detail.paused") : view.running ? t("inspect.running")
          : automatic && view.lowBattery ? t("inspect.low")
          : view.nextAt ? t("inspect.next", { time: formatStamp(view.nextAt, lang) }) : t("inspect.idle")}</span>
      </div>
      <button type="button" className="btn btn-sm" disabled={locked || view.stopped || !!draft || noScope}
        onClick={() => void submit(false)}>{t("inspect.run")}</button>
    </div>
    {automatic && view.backingOff && !view.stopped && !view.lowBattery && <span className="hint">{t("inspect.retry")}</span>}
    {view.lastAttempt && <p className="hint">{t("inspect.last", { time: formatStamp(view.lastAttempt, lang) })}
      {view.lastError && <span className="chip stop">{labelFor(t, "result", view.lastError)}</span>}</p>}
    {view.observations.length > 0 && <ul className="inspection-readings">
      {view.observations.map(item => <Reading key={item.action + (item.service ?? "")} item={item} />)}
    </ul>}
    <div className="inspection-modes" role="group" aria-label={t("inspect.title")}>
      {modes.map(mode => <button type="button" key={mode} aria-pressed={mode === cfg.mode}
        disabled={busy || (view.stopped && mode !== "manual")}
        onClick={() => changeMode(mode)}>{t(`inspect.${mode}`)}</button>)}
    </div>
    {linux && <p className="hint">{view.onBattery && <span className="chip warn">{t("inspect.discharging")}</span>} {t("inspect.power")}</p>}
    <div className="inspection-scope">
      {linux && <span className="chip">{t("code.system_health")}</span>}
      {!!policy?.allowedMounts.length && <label className="check">
        <input type="checkbox" disabled={busy} checked={cfg.disk}
          onChange={e => patch({ disk: e.target.checked, diskSeconds: cfg.diskSeconds || presets.balanced[1] })} />
        {t("dev.volumes")} · {policy.allowedMounts.join(", ")}
      </label>}
      {policy?.allowedServices.map(service => <label className="check" key={service}>
        <input type="checkbox" checked={cfg.services.includes(service)} disabled={busy}
          onChange={e => patch({ services: e.target.checked ? [...cfg.services, service] : cfg.services.filter(s => s !== service),
            serviceSeconds: cfg.serviceSeconds || presets.balanced[2] })} />
        <bdi className="mono">{service}</bdi>
      </label>)}
    </div>
    {(!policy?.allowedMounts.length || !policy.allowedServices.length) && <p className="hint">{t("inspect.scope")}</p>}
    {cfg.mode !== "manual" && <div className="inspection-cadence">
      {intervals.map((key, i) => selected[i] && <label className="field" key={key}>
        <span>{labels[i]}</span>
        {custom ? <input className="input mono" type="number" min="30" max="86400" step="1" required
          disabled={busy} value={cfg[key] || ""} onChange={e => patch({ [key]: Number(e.target.value) })} />
          : <strong>{duration(cadence?.[i] ?? 0)}</strong>}
      </label>)}
    </div>}
    {custom && <span className="hint">{t("inspect.bounds")}</span>}
    {draft && <div className="btn-row">
      <button type="button" className="btn btn-sm btn-primary"
        disabled={busy || invalid || (noScope && cfg.mode !== "manual") || (view.stopped && cfg.mode !== "manual")}
        onClick={() => void submit(true)}>{t("inspect.save")}</button>
      <button type="button" className="btn btn-sm" disabled={busy} onClick={() => { setDraft(null); setError(false); }}>{t("common.cancel")}</button>
      <span className="hint">{t("inspect.commit")}</span>
    </div>}
    {error && <span className="notice stop" role="alert">{t("vault.panel.error")}</span>}
  </section>;
}
