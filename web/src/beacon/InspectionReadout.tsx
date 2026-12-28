import { memo } from "react";
import { labelFor } from "../components/CodeLabel";
import { clampPercent, formatStamp, level } from "../format";
import { useLang, useT } from "../i18n";
import type { CardSample, InspectionCard } from "../types";

function Meter({ label, value, percent, hint, status = "ok" }: {
  label: string; value: string; percent?: number; hint: string; status?: string;
}) {
  return <span className="b-meter" data-level={status} title={hint}>
    <span className="b-meter-key">{label}</span>
    <strong>{value}</strong>
    <span className="b-meter-rail" aria-hidden="true">
      {percent !== undefined && <span style={{ width: clampPercent(percent) + "%" }} />}
    </span>
    <span className="sr">{hint}</span>
  </span>;
}

function sampleTime(ms: number, lang: string) {
  const date = new Date(ms);
  if (date.toDateString() !== new Date().toDateString()) {
    return date.toLocaleDateString(lang, { month: "numeric", day: "numeric" }) + " " +
      date.toLocaleTimeString(lang, { hourCycle: "h23", hour: "2-digit", minute: "2-digit" });
  }
  return date.toLocaleTimeString(lang, { hourCycle: "h23" });
}

// Display only owner inspection samples supplied by the inventory response.
// This component must remain passive, even when the selected device changes.
export const InspectionReadout = memo(function InspectionReadout({ card, id, stopped, offline }: {
  card: InspectionCard; id?: string; stopped?: boolean; offline?: boolean;
}) {
  const t = useT();
  const lang = useLang();
  const { system, disk, services = [], serviceCount = 0 } = card;
  const paused = stopped || card.stopped;
  const samples = [system, disk, ...services].filter((s): s is NonNullable<typeof s> => !!s);
  const latest = Math.max(0, ...samples.map(s => s.sampledAtUnixMs));
  const stamp = (s: CardSample) => formatStamp(new Date(s.sampledAtUnixMs).toISOString(), lang) +
    (s.cached ? " · " + t("inspect.cache") : "");
  const active = services.filter(s => s.state === "active").length;
  const complete = services.length === serviceCount;
  const abnormal = services.filter(s => s.state !== "active");
  const describe = (s: typeof services[number]) => s.name + " · " + labelFor(t, "service", s.state);
  const notice = paused ? t("detail.paused") : card.running ? t("inspect.running")
    : card.lastError ? t("readout.issue") + " · " + labelFor(t, "result", card.lastError)
    : card.lowBattery && card.mode !== "manual" ? t("readout.hold")
    : !latest ? t("readout.empty") : offline ? t("readout.previous") : "";
  const volume = disk && !disk.mount.startsWith("custom-mount-") ? " " + disk.mount : "";
  const temp = system?.cpuTempC;
  const battery = system?.batteryPercent;
  return <span id={id} className="b-readout" data-muted={!!(offline || paused)}>
    <span className="b-readout-line">
      {!paused && card.trend?.length ? <svg className="b-wave" style={{width:60}} viewBox="0 0 60 20" role="img" aria-label={"CPU · "+card.trend[0]![1]+"%"}>
        <polyline points={card.trend.map(([,v],i)=>[58-i*56/Math.max(1,card.trend!.length-1),18-v*.16].join(",")).join(" ")} stroke="currentColor" strokeWidth="1.6" fill="none"/>
        <circle cx="58" cy={18-card.trend[0]![1]*.16} r="2" fill="var(--signal)"/>
      </svg> :
      <svg className="b-wave" viewBox="0 0 40 18" fill="none" aria-hidden="true">
        <path d="M0 4h9M0 9h6M0 14h9M29 4h8M29 14h8" stroke="currentColor" strokeWidth="1.5"/>
        <path d="M5 9h8l3-5 4 12 4-14 3 7h8" stroke="currentColor" strokeWidth="2"/>
        <circle cx="36" cy="9" r="2.5" fill="var(--signal)"/>
      </svg>}
      <span className="sr">{t("inspect.title")}</span>
      <span className="b-mode">{t(`inspect.${card.mode}`)}</span>
      {!paused && latest > 0 && <time dateTime={new Date(latest).toISOString()}
        title={t("readout.latest") + " · " + formatStamp(new Date(latest).toISOString(), lang)}>
        <span className="sr">{t("readout.latest")}</span>{sampleTime(latest, lang)}
      </time>}
      {!paused && temp !== undefined && <span className="b-aux" title={t("readout.temp")}>
        <svg viewBox="0 0 12 18" aria-hidden="true">
          <path d="M4 9V3a2 2 0 1 1 4 0v6a4.2 4.2 0 1 1-4 0Z"/><path d="M6 6v8"/>
        </svg>
        <span className="sr">{t("readout.temp")}</span>{Math.round(temp)}°C
      </span>}
      {!paused && battery !== undefined && <span className="b-aux" data-low={battery < 20}
        title={system?.onBattery ? t("inspect.discharging") : t("inspect.battery")}>
        <svg viewBox="0 0 22 14" aria-hidden="true">
          <rect x="1" y="1" width="17" height="12" rx="1"/><path d="M21 5v4"/>
          <rect fill="currentColor" stroke="none" x="3" y="3" width={13 * clampPercent(battery) / 100} height="8"/>
        </svg>
        <span className="sr">{t("inspect.battery")}</span>{battery}%
      </span>}
    </span>
    {!paused && latest > 0 && <span className="b-meters">
      {system && <Meter label="CPU" percent={system.cpuBusyPercent}
        value={Number(system.cpuBusyPercent.toFixed(1)) + "%"} hint={stamp(system)}/>}
      {system?.memoryUsedPercent !== undefined && <Meter label={t("readout.memory")}
        percent={system.memoryUsedPercent} value={Math.round(system.memoryUsedPercent) + "%"} hint={stamp(system)}/>}
      {disk && <Meter label={t("readout.disk") + volume} percent={disk.usedPercent} status={level(disk.usedPercent)}
        value={disk.usedPercent + "%"} hint={t("readout.volume") + " · " + disk.mount + " · " + stamp(disk)} />}
      {serviceCount > 0 && <Meter label={t("disc.services")} status={abnormal.length || !complete ? "warn" : "ok"}
        value={(complete ? active : "—") + "/" + serviceCount} percent={complete ? active * 100 / serviceCount : undefined}
        hint={[t("readout.active"), ...services.map(s => describe(s) + " · " + stamp(s))].join("\n")} />}
    </span>}
    {notice && <span className="b-readout-note" data-alert={!paused && !!(card.lastError || card.lowBattery)}>
      {notice}
      {!paused && !latest && !card.running && card.nextAt && !card.lastError &&
        " · " + t("inspect.next", { time: sampleTime(Date.parse(card.nextAt), lang) })}
    </span>}
    {!paused && abnormal.length > 0 && <span className="b-readout-note" data-alert="true">
      {abnormal.map(describe).join(" / ")}
    </span>}
  </span>;
});
