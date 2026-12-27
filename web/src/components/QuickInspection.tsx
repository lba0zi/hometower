import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { refreshInspection } from "../api";
import { useT } from "../i18n";
import type { InspectionCard, OnboardDevice } from "../types";

type Phase = "running" | "updated" | "error";
interface Round {
  total: number;
  completed: number;
  updated: number;
  skipped: number;
  failed: string[];
  running: boolean;
}

function runnable(d: OnboardDevice) {
  const card = d.inspectionCard;
  return d.adoption === "managed" && d.protocol === "ssh" && !d.paused &&
    !!card?.version && !card.running && !card.stopped;
}

// Use exactly the revision shown on the card. No retry, fallback to another
// scope, or extra request to look up a newer version after a rejection.
async function checkDevice(id: string, version: string) {
  try {
    const view = await refreshInspection(id, version);
    return !view.stopped && !view.lastError && view.observations.length > 0 &&
      view.observations.every(o => o.resultCode === "ok" && !o.cached);
  } catch {
    return false;
  }
}

export function useCardInspections(refresh: () => Promise<boolean>, blocked: boolean, devices: OnboardDevice[] = []) {
  const [phases, setPhases] = useState<Record<string, Phase | undefined>>({});
  const [round, setRound] = useState<Round>();
  const pending = useRef(new Set<string>());
  const timers = useRef(new Map<string, number>());
  const batch = useRef<{ cancelled: boolean } | null>(null);
  const inventory = useRef<Map<string, OnboardDevice>>(new Map());
  useLayoutEffect(() => {
    inventory.current = new Map(devices.map(d => [d.id, d]));
  }, [devices]);
  useLayoutEffect(() => {
    // Latch an interruption even if the console resumes before the next slot.
    if (blocked && batch.current) batch.current.cancelled = true;
  }, [blocked]);
  useEffect(() => {
    const feedback = timers.current;
    const active = pending.current;
    return () => {
      feedback.forEach(timer => window.clearTimeout(timer));
      active.clear();
      batch.current = null;
    };
  }, []);

  useEffect(() => {
    if (!round || round.running || round.failed.length || round.skipped) return;
    const timer = window.setTimeout(() => setRound(undefined), 8000);
    return () => window.clearTimeout(timer);
  }, [round]);

  function start(id: string) {
    pending.current.add(id);
    window.clearTimeout(timers.current.get(id));
    setPhases(prev => ({ ...prev, [id]: "running" }));
  }
  function finish(id: string, result: Phase | undefined) {
    if (!pending.current.delete(id)) return;
    setPhases(prev => ({ ...prev, [id]: result }));
    timers.current.set(id, window.setTimeout(() => {
      timers.current.delete(id);
      setPhases(prev => ({ ...prev, [id]: undefined }));
    }, result === "error" ? 5000 : 2000));
  }
  async function run(id: string, version: string) {
    if (blocked || batch.current || !version || pending.current.has(id)) return;
    start(id);
    const success = await checkDevice(id, version);
    if (!pending.current.has(id)) return;
    const synced = await refresh();
    finish(id, success ? (synced ? "updated" : undefined) : "error");
  }

  const eligible = devices.filter(d => runnable(d) && phases[d.id] !== "running");
  async function runAll() {
    if (blocked || batch.current || !eligible.length) return;
    // Take a snapshot of the whole inventory, independent of search, paging
    // and pin order. Never include a device first seen after the click.
    const queue = eligible.filter(d => !pending.current.has(d.id));
    if (!queue.length) return;
    const token = { cancelled: false };
    batch.current = token;
    const report: Round = { total: queue.length, completed: 0, updated: 0,
      skipped: devices.length - queue.length, failed: [], running: true };
    setRound({ ...report });
    let cursor = 0;
    async function worker() {
      while (batch.current === token && cursor < queue.length) {
        const target = queue[cursor++]!;
        const live = inventory.current.get(target.id);
        const version = target.inspectionCard?.version;
        if (token.cancelled || !live || !runnable(live) || !version ||
            live.inspectionCard?.version !== version || pending.current.has(target.id)) {
          report.skipped++;
        } else {
          start(target.id);
          const ok = await checkDevice(target.id, version);
          if (batch.current !== token) return;
          finish(target.id, ok ? "updated" : "error");
          if (ok) report.updated++;
          else report.failed = [...report.failed, target.alias || target.code];
        }
        report.completed++;
        setRound({ ...report });
      }
    }
    // Two devices at most. The existing dashboard poll still runs for long
    // rounds. Only one extra inventory sync is needed when the last one ends.
    await Promise.all([worker(), worker()]);
    if (batch.current !== token) return;
    try {
      await refresh();
    } finally {
      if (batch.current === token) {
        batch.current = null;
        setRound({ ...report, running: false });
      }
    }
  }
  return { phases, blocked, run, runAll, eligible: eligible.length, round, dismiss: () => setRound(undefined) };
}

export type CardInspections = ReturnType<typeof useCardInspections>;

export function InspectAll({ checks }: { checks: CardInspections }) {
  const t = useT();
  const { round, eligible } = checks;
  const running = round?.running;
  const label = t("inspect.allScope", { count: running ? round.total : eligible });
  const summary = round && t("inspect.summary", {
    ok: round.updated, failed: round.failed.length, skipped: round.skipped,
  });
  return <div className="check-all">
    <button type="button" className="btn all-trigger" aria-busy={!!running}
      aria-label={label} title={label}
      disabled={checks.blocked || running || !eligible} onClick={() => void checks.runAll()}>
      <svg viewBox="0 0 26 22" width="24" height="20" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.8">
        <path d="M2 8V2h6m10 0h6v6M2 14v6h6m10 0h6v-6"/>
        <path className="all-wave" d="M0 11h8l3-5 3 10 3-5h7"/>
        <circle cx="24" cy="11" r="2" fill="var(--signal)" stroke="none"/>
      </svg>
      <span>{running ? t("inspect.running") : t("inspect.all")}</span>
      <b>{running ? round.completed + "/" + round.total : String(eligible).padStart(2, "0")}</b>
    </button>
    <div className="all-result" data-attention={!!round?.failed.length} role="status">
      {round && (running
        ? <progress aria-label={t("inspect.all")} value={round.completed} max={Math.max(1, round.total)}/>
        : <>
          <span>{summary}{round.failed.length > 0 && <bdi>{round.failed.join(" · ")}</bdi>}</span>
          <button type="button" aria-label={t("common.close")} onClick={checks.dismiss}>×</button>
        </>)}
    </div>
  </div>;
}

export function QuickInspection({ id, name, card, checks, stopped }: {
  id: string; name: string; card: InspectionCard; checks: CardInspections; stopped?: boolean;
}) {
  const t = useT();
  const paused = card.stopped || stopped;
  const phase = paused ? undefined : card.running ? "running" : checks.phases[id];
  const running = phase === "running";
  const disabled = paused || checks.blocked || checks.round?.running || running || !card.version;
  const action = t("inspect.run") + " · " + name;
  const caption = running ? t("inspect.running") : phase === "updated" ? t("ui.ready")
    : phase === "error" ? t("readout.issue") : t("inspect.run");
  return <button type="button" className="b-quick" data-phase={phase}
    disabled={disabled} aria-label={action} aria-busy={running}
    title={paused ? t("detail.paused") : !card.version ? t("inspect.scope") : action}
    onPointerDown={event => event.stopPropagation()}
    onClick={() => { if (!disabled && card.version) void checks.run(id, card.version); }}>
    <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="2">
      {phase === "updated" ? <path d="m3 12 6 6L21 5"/> : phase === "error" ?
        <path d="M12 4v11m0 3v3"/> : <>
          <path d="M20 11a8 8 0 1 0-1.3 5.5M20 4v7h-7"/>
          <circle cx="12" cy="12" r="2.2" fill="var(--signal)" stroke="none"/>
        </>}
    </svg>
    <span role="status">{caption}</span>
  </button>;
}
