import { useState } from "react";
import { labelFor } from "./CodeLabel";
import { useT, type Translate } from "../i18n";
import type { Device, OnboardDevice } from "../types";
import { connectionState, needsSetup } from "./DeviceStatus";

type Unit = Device | OnboardDevice;
const filters = [
  ["all", "disc.filter.all"], ["online", "dev.online"], ["offline", "dev.offline"], ["unknown", "dev.unknownReach"],
  ["pending", "dev.notManaged"], ["issues", "topo.issues"],
  ["paused", "detail.paused"], ["credential", "fleet.credentials"], ["cleanup", "stat.policy.cleanups"],
  ["ungrouped", "fleet.none"],
] as const;
type Filter = typeof filters[number][0];

function credentialIssue(d: Unit) {
  return "alias" in d && ["missing", "keyring_locked", "keyring_unavailable"].includes(d.credentialStatus ?? "");
}

function problem(d: Unit) {
  if (d.remoteCleanupPending) return "cleanup";
  if ("alias" in d) {
    if (d.observedFingerprint && d.hostKeyFingerprint && d.observedFingerprint !== d.hostKeyFingerprint) return "fingerprint";
    if (credentialIssue(d)) return "credential";
    if (d.lastFailure) return "failure";
    if (d.inspectionCard?.lastError) return "inspection";
  }
  if (d.adoption === "unsupported") return "unsupported";
  return connectionState(d) === "offline" ? "offline" : "";
}

export function issueLabel(t: Translate, d: Unit) {
  switch (problem(d)) {
    case "cleanup": return t("dev.grant.cleanup");
    case "fingerprint": return t("code.denied_host_key_mismatch");
    case "credential": return labelFor(t, "credential", "alias" in d ? d.credentialStatus : undefined);
    case "failure": return labelFor(t, "result", "alias" in d ? d.lastFailure?.code : undefined);
    case "inspection": return t("readout.issue");
    case "unsupported": return t("dev.adoption.unsupported");
    case "offline": return t("dev.offline");
    default: return "";
  }
}

function matches(d: Unit, filter: Filter) {
  switch (filter) {
    case "all": return true;
    case "pending": return needsSetup(d);
    case "issues": return !!problem(d);
    case "cleanup": return !!d.remoteCleanupPending;
    case "ungrouped": return "alias" in d && !d.group;
    case "credential": return credentialIssue(d);
    default: return connectionState(d) === filter;
  }
}

export function useMapFilters<D extends Unit>(
  devices: D[], clearSelection: () => void, jumpToDevices: () => void,
) {
  const t = useT();
  const [query, setQuery] = useState("");
  const [group, setGroup] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [dense, setDense] = useState<boolean>();
  const compact = dense ?? devices.length > 6;
  const groups = [...new Set(devices.flatMap(d => "group" in d && d.group ? [d.group] : []))].sort();
  const text = query.trim().toLowerCase();
  const candidates = devices.filter(d => {
    if (group && (!("group" in d) || group !== d.group)) return false;
    if (!text) return true;
    const fields = "alias" in d ? [d.alias, d.group, d.inspectionCard?.asset, d.inspectionCard?.tags, d.osFamily, d.username, d.protocol, d.sshProfile, String(d.port), issueLabel(t, d)] : [d.hostname];
    return [d.address, d.code, d.platform, ...fields].some(s => s?.toLowerCase().includes(text));
  });
  const visible = candidates.filter(d => matches(d, filter));
  const reset = () => {
    setQuery("");
    setGroup("");
    setFilter("all");
    clearSelection();
  };
  const toolbar = <header className="cm-head">
    <div className="cm-tools">
      <label className="search">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <circle cx="10" cy="10" r="7" /><path d="M15 15L22 22" />
        </svg>
        <input type="search" aria-label={t("ui.search")} placeholder={t("ui.search")} value={query}
          onKeyDown={e => {
            if (e.key !== "Enter" || e.nativeEvent.isComposing || !visible.length) return;
            // Avoid also activating the newly focused button on the same Enter.
            e.preventDefault();
            jumpToDevices();
          }}
          onChange={e => { setQuery(e.target.value); clearSelection(); }} />
      </label>
      {(!!groups.length || !!group) && (
        <select className="cm-group" aria-label={t("disc.group")} value={group}
          onChange={e => { setGroup(e.target.value); clearSelection(); }}>
          <option value="">{t("disc.group.all")}</option>
          {group && !groups.includes(group) && <option value={group}>{group}</option>}
          {groups.map(g => <option key={g} value={g}>{g}</option>)}
        </select>
      )}
      <button type="button" aria-pressed={compact} className="cm-compact" onClick={() => setDense(!compact)}>
        <svg width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <path d="M1 3h3m3 0h10M1 9h3m3 0h10M1 15h3m3 0h10"/>
        </svg>
        {t("topo.compact")}
      </button>
    </div>
    <div className="cm-facets" role="group" aria-label={t("topo.devices")}>
      {filters.filter(([key]) => key === "all" || key === "online" || key === "offline" || key === "pending" || key === "issues" || key === filter || devices.some(d => matches(d, key))).map(([key, label]) => <button type="button" key={key} data-filter={key}
        aria-pressed={key === filter} onClick={() => { setFilter(key); clearSelection(); }}>
        {t(label)} <b>{candidates.filter(d => matches(d, key)).length}</b>
      </button>)}
      {(query || group || filter !== "all") && <button type="button" className="cm-clear" onClick={reset}>
        {t("topo.reset")} ×
      </button>}
    </div>
    <p>{t("topo.sub")}</p>
    <button type="button" className="cm-jump" disabled={!visible.length} onClick={jumpToDevices}>
      {visible.length ? <>{t("topo.devices")} · {visible.length} ↓</> : t("disc.emptyFiltered")}
    </button>
  </header>;
  return { visible, compact, toolbar };
}
