import { useEffect, useRef, useState } from "react";
import { refreshInspection } from "../api";
import { useT } from "../i18n";
import type { InspectionCard } from "../types";

type Phase = "running" | "updated" | "error";

// A check belongs to one device, even if the operator changes view before
// it finishes. Never retry a rejected revision with a different scope.
export function useCardInspections(refresh: () => Promise<boolean>, blocked: boolean) {
  const [phases, setPhases] = useState<Record<string, Phase | undefined>>({});
  const pending = useRef(new Set<string>());
  const timers = useRef(new Map<string, number>());
  useEffect(() => {
    const feedback = timers.current;
    const active = pending.current;
    return () => {
      feedback.forEach(timer => window.clearTimeout(timer));
      active.clear();
    };
  }, []);

  async function run(id: string, version: string) {
    if (blocked || !version || pending.current.has(id)) return;
    pending.current.add(id);
    window.clearTimeout(timers.current.get(id));
    setPhases(prev => ({ ...prev, [id]: "running" }));
    let success = false;
    try {
      const view = await refreshInspection(id, version);
      success = !view.stopped && !view.lastError && view.observations.length > 0 &&
        view.observations.every(o => o.resultCode === "ok" && !o.cached);
    } catch {
      // Fetch the current policy and results after a conflict or a lost reply.
    }
    if (!pending.current.has(id)) return;
    const synced = await refresh();
    if (!pending.current.delete(id)) return;
    const result = success ? (synced ? "updated" : undefined) : "error";
    setPhases(prev => ({ ...prev, [id]: result }));
    timers.current.set(id, window.setTimeout(() => {
      timers.current.delete(id);
      setPhases(prev => ({ ...prev, [id]: undefined }));
    }, success ? 2000 : 5000));
  }
  return { phases, blocked, run };
}

export type CardInspections = ReturnType<typeof useCardInspections>;

export function QuickInspection({ id, name, card, checks, stopped }: {
  id: string; name: string; card: InspectionCard; checks: CardInspections; stopped?: boolean;
}) {
  const t = useT();
  const paused = card.stopped || stopped;
  const phase = paused ? undefined : card.running ? "running" : checks.phases[id];
  const running = phase === "running";
  const disabled = paused || checks.blocked || running || !card.version;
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
