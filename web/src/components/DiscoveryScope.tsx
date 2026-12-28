import { memo, useEffect, useId, useState } from "react";
import { fetchDiscoveryActivity } from "../api";
import { useT } from "../i18n";
import { meridian, meridians, sigil } from "./BrandMark";
import { RadarIcon } from "./Icons";

type ScopeProps = {
  enabled: boolean;
  manual: boolean;
  failed: boolean;
  busy: boolean;
  last?: import("./DiscoveryWatch").ScanSummary;
  count: number;
  identified: number;
  connectable: number;
  lastSeen: string;
  onScan: () => void;
  onToggle: () => void;
  onSweepEnd?: () => Promise<boolean>;
};

type Signal = "paused" | "idle" | "scanning" | "failed" | "unknown";

// Observe the existing background job only while its instrument is visible.
// Foreground scans use their own request lifecycle, including the first scan
// before the enable toggle has made it back into the console snapshot.
function useSignal(enabled: boolean, manual: boolean, failed: boolean, onSweepEnd: ScopeProps["onSweepEnd"]): Signal {
  const [signal, setSignal] = useState<Signal>("idle");
  useEffect(() => {
    if (!enabled || manual) {
      setSignal("idle");
      return;
    }
    let timer: number | undefined;
    let request: AbortController | undefined;
    let sweeping = false;
    async function sample() {
      const controller = new AbortController();
      request = controller;
      try {
        const status = await fetchDiscoveryActivity(controller.signal);
        if (controller.signal.aborted) return;
        setSignal(status.scanning ? "scanning" : !status.enabled ? "paused" : status.failed ? "failed" : "idle");
        if (sweeping && !status.scanning) void onSweepEnd?.();
        sweeping = status.scanning;
      } catch {
        if (!controller.signal.aborted) setSignal("unknown");
      } finally {
        if (!controller.signal.aborted) timer = window.setTimeout(sample, 1500);
      }
    }
    function stop() {
      window.clearTimeout(timer);
      request?.abort();
    }
    function visible() {
      stop();
      if (!document.hidden) void sample();
    }
    visible();
    document.addEventListener("visibilitychange", visible);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", visible);
    };
  }, [enabled, manual, onSweepEnd]);
  if (manual) return "scanning";
  if (!enabled) return "paused";
  return failed && signal === "idle" ? "failed" : signal;
}

const range = (n: number) => Array.from({ length: n }, (_, i) => i);
const beam = range(36).map(i => (
  <path key={i} d="M0 0H240A240 240 0 0 0 239.85 -8.8Z" fill="currentColor"
    opacity={0.5 * (1 - i / 36) ** 2} transform={`rotate(${-2 * i})`} />
));
const ticks = range(120).map(i => (
  <path key={i} d={i % 5 ? "M246 0h5" : "M244 0h13"} transform={`rotate(${3 * i})`}
    strokeWidth={i % 5 ? 1 : 2} opacity={i % 5 ? 0.55 : 1} vectorEffect="non-scaling-stroke"/>
));
const grid = range(25).map(i => <path key={i} d={`M${300 + (i - 12) * 11} 84L${300 + (i - 12) * 63} 300`}/>);
const contacts = [
  [29, 190], [197, 206], [143, 168], [323, 214], [70, 150], [224, 222],
  [5, 160], [167, 222], [115, 212], [348, 212], [47, 119], [155, 120],
] as const;

// HT-84, an orthographic sweep on a foreshortened plane. The pips represent
// stored entries, capped for legibility; neither position nor distance is data.
const ScopeArt = memo(function ScopeArt({ count }: { count: number }) {
  const id = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  return <svg className="scope-art" viewBox="0 0 600 300" aria-hidden="true" fill="none">
    <defs>
      <linearGradient id={id + "h"} x2="0" y2="1">
        <stop stopColor="currentColor" stopOpacity="0" />
        <stop offset=".5" stopColor="currentColor" stopOpacity=".3" />
        <stop offset="1" stopColor="currentColor" stopOpacity=".03" />
      </linearGradient>
      <linearGradient id={id + "mark"} x2="0" y2="1">
        <stop stopColor="currentColor"/><stop offset=".45" stopColor="var(--scope-white)"/>
        <stop offset=".47" stopColor="var(--brand)"/><stop offset="1" stopColor="currentColor"/>
      </linearGradient>
    </defs>
    <g stroke={`url(#${id}h)`}>{grid}</g>
    <g stroke="currentColor" strokeWidth=".8" opacity=".25">
      {[90, 94, 100, 108, 119, 134, 154, 181, 217, 265].map(y => <path key={y} d={`M0 ${y}h600`}/>)}
      <path d="M300 10v278M25 181h550" strokeDasharray="4 5"/>
    </g>
    <g transform="translate(300 181) scale(1 .395)">
      <g stroke="currentColor">
        {ticks}
        {[46, 94, 142, 190, 240].map(r => <circle key={r} r={r} opacity={r === 240 ? .98 : .44}
          strokeDasharray={r === 142 ? "2 5" : undefined} vectorEffect="non-scaling-stroke"/>)}
        <circle className="scope-ripple" r="240" strokeWidth="2" vectorEffect="non-scaling-stroke"/>
        <circle className="scope-ripple secondary" r="240" strokeWidth="2" vectorEffect="non-scaling-stroke"/>
      </g>
      <g className="scope-arm">
        {beam}
        <path stroke="var(--scope-white)" strokeWidth="2" d="M0 0H258" vectorEffect="non-scaling-stroke"/>
        <ellipse cx="242" rx="5" ry="12" fill="var(--signal)"/>
      </g>
    </g>
    <g transform="translate(300 181)">
      {contacts.slice(0, count).map(([angle, r]) => {
        const u = angle * Math.PI / 180;
        return <g key={angle} transform={`translate(${r * Math.cos(u)} ${.395 * r * Math.sin(u)})`}>
          <path d="M0 0V-12" stroke="currentColor"/>
          <circle cy="-12" r="3.5" fill="var(--scope-white)"/>
          <g transform="translate(0 -12)">
            <circle className="scope-echo" r="10" stroke="currentColor" strokeWidth="2"
              style={{ animationDelay: `${(angle / 360 - 1) * 3}s` }}/>
          </g>
        </g>;
      })}
    </g>
    <g className="scope-sphere">
      <ellipse cx="300" cy="181" rx="43" ry="10" stroke="currentColor" strokeWidth="2"/>
      <ellipse cx="300" cy="181" rx="27" ry="6" fill="currentColor"/>
      <g transform="translate(300 102) rotate(-17) scale(.79)" stroke="currentColor">
        <circle r="96" fill="var(--scope-ground)" strokeWidth="2" />
        {meridians.map(i => <path d={meridian(i, 0)} key={i} opacity=".7" />)}
        {range(13).map(i => {
          const a = (i - 6) * Math.PI / 14;
          return <ellipse key={i} cy={94 * Math.sin(a)} rx={96 * Math.cos(a)} ry={17 * Math.cos(a)} opacity=".58"/>;
        })}
        <path d="M-103 0H103M0-104V104" strokeWidth="2"/>
      </g>
      <g transform="translate(249 70) skewX(-10)">
        <path d={sigil} transform="translate(-5 6) scale(.88)" fill="currentColor" opacity=".48"/>
        <path d={sigil} transform="scale(.88)" strokeWidth="6" stroke="var(--scope-ground)"
          paintOrder="stroke" fill={`url(#${id}mark)`}/>
      </g>
      <path d="M150 145Q233 166 427 54L456 36" stroke="currentColor" strokeWidth="2"/>
      <path d="M167 151Q260 160 434 54" stroke="currentColor" strokeDasharray="32 3 12 4 5 6"/>
      <circle cx="434" cy="50" r="7" stroke="var(--scope-ground)" strokeWidth="2" fill="var(--signal)"/>
    </g>
    <g stroke="currentColor" opacity=".9" strokeWidth="1.5">
      <path d="M18 38V16H40M560 16H582V38M18 262V284H40M560 284H582V262"/>
      <path d="M41 181h-20m10-10v20M559 181h20m-10-10v20"/>
    </g>
    <g fill="currentColor" fontSize="12" fontWeight="600" letterSpacing="2">
      <text x="35" y="38">HT–84</text><text x="565" y="38" textAnchor="end">LAN</text>
      <text x="35" y="271">00°</text><text x="565" y="271" textAnchor="end">360°</text>
    </g>
  </svg>;
});

export function DiscoveryScope(props: ScopeProps) {
  const t = useT();
  const last = props.last;
  const rate = last && last.total ? Math.round(100 * last.identified / last.total) + "%" : "—";
  const { enabled, busy, manual, failed, onSweepEnd, count, identified, connectable, lastSeen } = props;
  const state = useSignal(enabled, manual, failed, onSweepEnd);
  const scanning = state === "scanning";
  const status = {
    paused: t("disc.status.paused"), idle: t("disc.status.active"),
    scanning: t("disc.status.scanning"), failed: t("disc.failed"), unknown: t("disc.unknown"),
  }[state];
  return <>
    <header className="scope-head" data-state={state} data-count={count}>
      <div className="scope-display">
        <ScopeArt count={last?.total ?? count} />
        <span className="scope-plate" aria-hidden="true"><i /><i /></span>
      </div>
      <div className="scope-console">
        <div className="scope-state" role="status"><i aria-hidden="true"/>{status}</div>
        <h3>{t("disc.title")}</h3>
        <p>{t("disc.sub")}</p>
        {last ? <dl aria-live="polite">
          <div><dt>{t("watch.rate")}</dt><dd>{rate}</dd></div>
          <div><dt>{t("watch.named")}</dt><dd>{last.named}/{last.total}</dd></div>
          <div><dt>{t("watch.matched")}</dt><dd>{last.managedMatches}</dd></div>
        </dl> : <dl>
          <div><dt>{t("disc.stored")}</dt><dd>{String(count).padStart(2, "0")}</dd></div>
          <div><dt>{t("disc.filter.identified")}</dt><dd>{String(identified).padStart(2, "0")}</dd></div>
          <div><dt>{t("disc.filter.connectable")}</dt><dd>{String(connectable).padStart(2, "0")}</dd></div>
        </dl>}
        {last && <small>{last.identified}/{last.total} · {t("watch.basis")}</small>}
        <div className="scope-actions">
          <button type="button" className={enabled ? "btn" : "btn btn-primary"}
            disabled={busy || manual} onClick={props.onToggle}>{enabled ? t("disc.on") : t("disc.off")}</button>
          <button type="button" className={enabled ? "btn btn-primary" : "btn"}
            disabled={busy || scanning || !enabled || state === "paused"} onClick={props.onScan}>
            <RadarIcon width={18} height={18} />{t("disc.scan")}
          </button>
        </div>
        {lastSeen && <small>{t("disc.lastDiscovered")} · {lastSeen}</small>}
      </div>
    </header>
    {(last?.total ?? count) === 0 && (state === "idle" || state === "paused") &&
      <p className="empty">{state === "idle" ? t("disc.empty") : t("disc.emptyPaused")}</p>}
  </>;
}
