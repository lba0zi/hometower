import { useState } from "react";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import type { DiscoveryLead, OnboardDevice } from "../types";

export type Notice = {
  id: number;
  lead: string;
  at: string;
  kind: "new" | "missing" | "returned" | "moved" | "online" | "offline";
  previous?: string;
};
export type ScanSummary = { at: string; total: number; named: number; identified: number; managedMatches: number };
export type NetworkScope = { recent?: {network:string;subnet:string;seconds:number}[]; intervalSeconds?: number; subnet?: string; last?: ScanSummary; history?: string[]; selected: string; networks: { id: string; label: string }[] };
export type Bulletin = { changes: Notice[]; scope?: NetworkScope };

// Managed reachability is independent of multicast visibility. Use only
// recorded state transitions, without triggering SSH or polling from here.
export function deviceChanges(before: OnboardDevice[], after: OnboardDevice[], stamp: number): Notice[] {
  const known = new Map(before.filter(d => d.adoption === "managed" && !d.paused).map(d => [d.id, d]));
  const changes: Notice[] = [];
  for (const d of after) {
    const last = known.get(d.id);
    if (!last || d.paused || d.adoption !== "managed") continue;
    if (last.address !== d.address) {
      changes.push({ id: stamp, lead: d.id, at: new Date(stamp).toISOString(), kind: "moved", previous: last.address });
    }
    if (last.reachability !== "unknown" && d.reachability !== "unknown" && last.reachability !== d.reachability) {
      changes.push({ id: stamp, lead: d.id, at: new Date(stamp).toISOString(), kind: d.reachability });
    }
  }
  return changes;
}

export function visibleNotices(items: Notice[], devices: OnboardDevice[], leads: DiscoveryLead[]) {
  const names = new Map(leads.filter(l => l.state === "pending").map(l => [l.id, l]));
  const prior = new Map(leads.filter(l => l.state === "pending" || l.state === "adopted").map(l => [l.id, l.address]));
  const managed = new Map(devices.filter(d => d.adoption === "managed").map(d => [d.id, d]));
  return items.flatMap(event => {
    const device = managed.get(event.lead);
    const lead = names.get(event.lead);
    const address = device?.address || lead?.address;
    if (!address) return [];
    const from = device ? event.previous : prior.get(event.previous ?? "");
    return [{
      ...event, address, from,
      name: device?.alias || lead?.alias || (lead?.evidence?.includes("name:fallback") ? lead.hostname : lead?.deviceName) || lead?.hostname || address,
      key: [event.at, event.id, event.kind, event.lead].join(":"),
    }];
  }).sort((a,b) => Date.parse(b.at) - Date.parse(a.at)).slice(0,40);
}

export type WatchProps = {
  scope?: NetworkScope;
  notices: ReturnType<typeof visibleNotices>;
  unread: number;
  markRead: () => void;
  selectNetwork: (id: string, subnet?: string, intervalSeconds?: number) => Promise<void>;
};

function ScopeSettings({ scope, save, locked }: { scope: NetworkScope; save: WatchProps["selectNetwork"]; locked: boolean }) {
  const t = useT();
  const [subnet, setSubnet] = useState(scope.subnet ?? "");
  const [seconds, setSeconds] = useState(String(scope.intervalSeconds ?? 30));
  return <>
    {scope.selected && <label>IPv4 CIDR
      <input className="input" size={26} maxLength={180} disabled={locked} value={subnet} onChange={e => setSubnet(e.target.value)} />
    </label>}
    <label>{t("m1.interval")}
      <input className="input" type="number" min="30" max="86400" disabled={locked} value={seconds} onChange={e => setSeconds(e.target.value)} />
    </label>
    <button type="button" className="btn btn-sm" disabled={locked || !/^\d{2,5}$/.test(seconds) || +seconds < 30 || +seconds > 86400 ||
      (+seconds === scope.intervalSeconds && subnet.trim() === (scope.subnet ?? ""))}
      onClick={() => void save(scope.selected, subnet.trim(), +seconds).catch(() => {})}>{t("inspect.save")}</button>
  </>;
}

export function DiscoveryWatch({ watch, locked }: { watch: WatchProps; locked: boolean }) {
  const t = useT(), lang = useLang();
  const { scope, notices, unread } = watch;
  const unavailable = scope?.selected && !scope.networks.some(n => n.id === scope.selected);
  return <section className="ht-watch">
    {scope && <div className="watch-network">
      <label>{t("watch.scope")}
        <select value={scope.selected} disabled={locked} onChange={e => void watch.selectNetwork(e.currentTarget.value).catch(() => {})}>
          <option value="">{t("watch.all")}</option>
          {unavailable && <option value={scope.selected} disabled>{t("watch.lost")}</option>}
          {scope.networks.map(n => <option key={n.id} value={n.id}>{n.label}</option>)}
        </select>
      </label>
      <ScopeSettings key={JSON.stringify([scope.selected, scope.subnet, scope.intervalSeconds])} scope={scope}
        save={watch.selectNetwork} locked={locked || !!unavailable} />
      <small>{t("watch.help")} {t("m1.ranges")}</small>
      {!!scope.recent?.length && <details><summary>{t("m1.recent")} · {scope.recent.length}</summary>
        {scope.recent.map(p=><button type="button" key={p.network+"|"+p.subnet} className="btn btn-sm"
          disabled={locked || !scope.networks.some(n=>n.id===p.network)}
          onClick={()=>void watch.selectNetwork(p.network,p.subnet,p.seconds).catch(()=>{})}>
          {p.network} · {p.subnet || t("watch.all")} · {p.seconds}s
        </button>)}
      </details>}
    </div>}
    <details>
      <summary>{t("watch.title")} · {notices.length} {unread > 0 && <b aria-live="polite">+{unread}</b>}</summary>
      <div className="watch-tools"><small>{t("watch.hint")}</small>
        {unread > 0 && <button type="button" className="btn" onClick={watch.markRead}>{t("watch.read")}</button>}
      </div>
      <ol>{notices.map(n => <li key={n.key}>
        <strong data-kind={n.kind}>{t(`watch.${n.kind}`)}</strong>
        <bdi>{n.name}</bdi>
        <code>{n.from && <>{n.from} → </>}{n.address}</code>
        <time dateTime={n.at}>{formatStamp(n.at, lang)}</time>
      </li>)}</ol>
    </details>
  </section>;
}
