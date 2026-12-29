import { useMemo, useState } from "react";
import type { DiscoveryLead } from "../types";
import { useT } from "../i18n";
import { mergeDiscoveryLeads } from "../api";

export function candidateConflicts(leads: DiscoveryLead[]) {
  const seen = new Map<string,DiscoveryLead>();
  const pairs:[DiscoveryLead,DiscoveryLead][] = [];
  for (const l of leads) {
    if (l.state !== "pending") continue;
    const keys = [l.address, (l.hostname || "").trim().toLowerCase().replace(/\.$/,"")];
    const paired = new Set<string>();
    keys.forEach((value, index) => {
      if (!value) return;
      const key = JSON.stringify([l.protocolHint || "",index,value]);
      const other = seen.get(key);
      if (!other) seen.set(key,l);
      else if (other.id !== l.id && !paired.has(other.id)) {
        pairs.push([other,l]);
        paired.add(other.id);
      }
    });
  }
  return pairs;
}

export function CandidateReview({ leads, busy, act }: {
  leads:DiscoveryLead[]; busy:boolean; act:(work:()=>Promise<unknown>)=>Promise<void>;
}) {
  const t=useT();
  const pairs=useMemo(()=>candidateConflicts(leads),[leads]);
  const [pending,setPending]=useState("");
  if (!pairs.length) return null;
  return <details className="card registration">
    <summary>{t("m1.conflicts")} · {pairs.length}</summary>
    <p className="notice warn">{t("m1.mergeHint")}</p>
    {pairs.slice(0,20).map(([a,b])=><div key={a.id+"-"+b.id} className="watch-tools">
      {[a,b].map(keep=>{
        const other=keep.id===a.id?b:a;
        const target=JSON.stringify([keep.id,other.id,keep.alias,other.alias,keep.group,other.group]);
        return <div key={keep.id} className="field">
          <bdi>{keep.alias || keep.deviceName} · {keep.group} · {keep.hostname}</bdi>
          <code>{keep.address} · {keep.port} · {keep.vendor} · {keep.protocolHint}</code>
          {pending===target?<div className="btn-row">
            <button type="button" className="btn" onClick={()=>setPending("")}>{t("common.cancel")}</button>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={()=>{
              setPending("");
              void act(()=>mergeDiscoveryLeads(keep.id,other.id)).catch(()=>{});
            }}>{t("m1.merge")}</button>
          </div>:<button type="button" className="btn btn-sm" disabled={busy} onClick={()=>setPending(target)}>{t("m1.keep")}</button>}
        </div>;
      })}
    </div>)}
  </details>;
}
