import { useEffect, useState } from "react";
import { useT, useLang } from "../i18n";
import { formatStamp } from "../format";
import type { AccessRule, AccessSettings, Action, AgentGrant, DevicePolicy, OnboardDevice } from "../types";
import { fetchLocalDeviceDetail, fileRoots, type FileRoot } from "../api";
import { CodeLabel, labelFor } from "./CodeLabel";

const fileRequests: Action[] = ["file_upload","file_delete","file_restore"];
const canProposeOperation = (a:Action) => a === "service_control" || a === "process_terminate";
const operations: Action[] = [
  "service_control", "process_terminate",
  "device_profile", "system_health", "disk_usage", "service_health",
  ...fileRequests,"directory_list","device_hardware","system_logs","processes_list","resource_history", "network_status", "alerts_list", "services_list",
  "file_read", "file_download", "config_update", "command_run",
];

function sameTarget(rule: AccessRule, action: Action, service?: string) {
  return rule.action === action && rule.service === service;
}

export type AccessScope = Pick<AgentGrant, "actions" | "accessRules" | "revoked">;

function initialRule(grant: AccessScope | undefined, action: Action, service?: string): AccessRule {
  const saved = grant?.accessRules?.find((r) => sameTarget(r, action, service));
  if (saved) return saved;
  // New service names never inherit direct access from earlier grants.
  const ask = [...fileRequests,"directory_list","device_hardware","system_logs","processes_list","resource_history","network_status","alerts_list","services_list"].includes(action) ? true : action === "service_health" ? grant?.actions.includes(action)
    : (action === "file_read" || action === "file_download") && !grant?.actions.includes(action);
  return { action, service, mode: ask ? "ask" : "permanent" };
}

function RuleLabel({ rule }: { rule: AccessRule }) {
  const t = useT();
  const lang = useLang();
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!rule.expiresAt) return;
    const ms = Date.parse(rule.expiresAt) - Date.now();
    const timer = window.setTimeout(() => setNow(Date.now()), Math.max(0, ms + 10));
    return () => window.clearTimeout(timer);
  }, [rule.expiresAt]);
  if (rule.mode === "limited") return <>{t("access.left",{n:rule.remaining ?? 0})}</>;
  if (rule.mode === "timed") {
    if (!rule.expiresAt || Date.parse(rule.expiresAt) <= now) return <>{t("access.expired")}</>;
    return <>{t("access.until", { time: formatStamp(rule.expiresAt, lang) })}</>;
  }
  return <>{t(rule.mode === "ask" ? "access.ask" : rule.mode === "deny" ? "access.deny" : "access.permanent")}</>;
}

// The map and the editor must agree, including at a timed grant's deadline.
export function useAccessTime(scopes: AccessScope[]) {
  const [now, setNow] = useState(() => Date.now());
  const expiries = scopes.flatMap((g) => (g.accessRules ?? []).flatMap((r) => r.expiresAt ? [Date.parse(r.expiresAt)] : []));
  const next = Math.min(...expiries.filter((deadline) => deadline > now));
  useEffect(() => {
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(() => setNow(Date.now()), Math.max(0, next - Date.now() + 10));
    return () => window.clearTimeout(timer);
  }, [next]);
  return now;
}

export function grantedActions(grant: AccessScope, policy: DevicePolicy | undefined, now: number) {
  if (grant.revoked) return [];
  const usable = (r: AccessRule) => r.mode === "limited" ? (r.remaining ?? 0)>0 : r.mode === "timed" ? Date.parse(r.expiresAt ?? "") > now
    : (r.mode === "permanent" || r.mode === "ask") && !r.expiresAt;
  return grant.actions.filter((a) => {
    if (a !== "service_health") return usable(initialRule(grant, a));
    const services = policy?.allowedServices ?? grant.accessRules?.flatMap((r) => r.service ? [r.service] : []) ?? [];
    return services.some((name) => usable(initialRule(grant, a, name)));
  });
}

export function GrantState({ grant, policy }: { grant: AgentGrant; policy?: DevicePolicy }) {
  const t = useT();
  const now = useAccessTime([grant]);
  const active = grantedActions(grant, policy, now).length > 0;
  return <span className={grant.revoked || !active ? "chip stop" : "chip ok"}>
    {grant.revoked ? t("vault.revoked") : active ? t("vault.active") : t("access.deny")}
  </span>;
}

export function GrantSummary({ grant, policy }: { grant: AccessScope; policy?: DevicePolicy }) {
  const t = useT();
  return <span className="read-summary">
    {grant.actions.map((a) => {
      const names = a === "service_health"
        ? policy?.allowedServices ?? grant.accessRules?.flatMap((r) => r.service ? [r.service] : []) ?? []
        : [];
      return <span className="read-summary-line" key={a}>
        <CodeLabel raw={a} />
        {!grant.revoked && ((canProposeOperation(a) || a === "config_update" || a === "command_run") ? t("mcp.approval")
          : names.length ? names.map((service) => <span key={service}>
            <bdi className="mono">{service}</bdi> · <RuleLabel rule={initialRule(grant, a, service)} />
          </span>) : a === "service_health" && policy ? t("access.noServices")
          : <RuleLabel rule={initialRule(grant, a)} />)}
      </span>;
    })}
  </span>;
}

function ModeSelect({ rule, disabled, onChange }: {
  rule: AccessRule; disabled: boolean; onChange: (rule: AccessRule) => void;
}) {
  const t = useT();
  const { action, service } = rule;
  const value = rule.newUses ? "use-"+rule.newUses : rule.durationSeconds ? String(rule.durationSeconds) : rule.mode;
  return <label className="read-choice">
    {service && <bdi className="mono">{service}</bdi>}
    <select className="select" aria-label={service ?? labelFor(t, "action", action)} disabled={disabled}
      value={value} onChange={(ev) => {
        const selected = ev.target.value;
        if (selected.startsWith("use-")) {
          onChange({action,service,rootId:rule.rootId,mode:"limited",newUses:Number(selected.slice(4))});
        } else if (selected === "3600" || selected === "86400") {
          onChange({ action, service, rootId: rule.rootId, mode: "timed", durationSeconds: selected === "3600" ? 3600 : 86400 });
        } else if (selected === "deny" || selected === "ask" || selected === "permanent") {
          onChange({ action, service, rootId: rule.rootId, mode: selected });
        }
      }}>
      {service && <option value="deny">{t("access.deny")}</option>}
      <option value="ask">{t("access.ask")}</option>
      {rule.expiresAt && <option value="timed"><RuleLabel rule={rule} /></option>}
      {rule.mode==="limited" && !rule.newUses && <option value="limited"><RuleLabel rule={rule}/></option>}
      {[1,5,10].map(n=><option key={n} value={"use-"+n}>{t("access.limit",{n})}</option>)}
      <option value="3600">{t("access.hour")}</option>
      <option value="86400">{t("access.day")}</option>
      <option value="permanent">{t("access.permanent")}</option>
    </select>
  </label>;
}

function DirectoryScope({ deviceId, rule, disabled, onChange }: {
  deviceId: string; rule: AccessRule; disabled: boolean; onChange: (rule: AccessRule) => void;
}) {
  const t = useT();
  const [roots, setRoots] = useState<FileRoot[]>([]);
  const writable = fileRequests.includes(rule.action);
  useEffect(() => {
    let active = true;
    void fetchLocalDeviceDetail(deviceId).then(async ({ inspection }) => {
      if (!active || !inspection?.version) return;
      const result = await fileRoots(deviceId, inspection.version, "list");
      if (active) setRoots((result.directories ?? []).filter((entry) => !writable || entry.writable));
    }).catch(() => { if (active) setRoots([]); });
    return () => { active = false; };
  }, [deviceId, writable]);
  return <label className="read-choice">
    <select className="select" disabled={disabled || !roots.length} aria-label={t("m3.scope")}
      value={rule.rootId ?? ""} onChange={(ev) => onChange({ ...rule, rootId: ev.target.value })}>
      <option value="" disabled>{t("m3.scope")}</option>
      {roots.map((root) => <option key={root.id} value={root.id}>{root.path}</option>)}
    </select>
  </label>;
}

interface Draft {
  scope: string;
  actions: Action[];
  edits: AccessRule[];
}

export function AccessEditor({ clientId, deviceId, grant, device, policy, disabled, save }: {
  clientId: string;
  deviceId: string;
  grant?: AgentGrant;
  device?: OnboardDevice;
  policy?: DevicePolicy;
  disabled: boolean;
  save: (actions: Action[], access: AccessSettings) => void;
}) {
  const t = useT();
  const [draft, setDraft] = useState<Draft | null>(null);
  const scope = JSON.stringify([clientId, deviceId, grant?.policyVersion, grant?.accessRules, policy?.updatedAt, grant?.revoked]);
  // Switching devices, revocation and policy refreshes discard stale choices.
  if (draft && draft.scope !== scope) setDraft(null);
  const saved = grant?.revoked ? undefined : grant;
  const current = draft?.scope === scope ? draft : { scope, actions: saved?.actions ?? [], edits: [] };
  const services = policy?.allowedServices ?? [];
  const canHealth = device?.osFamily === "linux" && device.protocol === "ssh";
  const locked = disabled || !device;
  const lookup = (a: Action, service?: string) =>
    current.edits.find((r) => sameTarget(r, a, service)) ?? initialRule(saved, a, service);
  const rulesFor = (action: Action) => action === "service_health"
    ? services.map((name) => lookup(action, name)) : (canProposeOperation(action) || action === "config_update" || action === "command_run") ? [] : [lookup(action)];
  const change = (rule: AccessRule) => setDraft({
    ...current, edits: [...current.edits.filter((r) => !sameTarget(r, rule.action, rule.service)), rule],
  });

  return <div className="read-editor field">
    <span>{t("grant.actions")}</span>
    <div className="read-grid">
      {operations.map((a) => {
        const checked = current.actions.includes(a);
        const unavailable = (["system_health","command_run","service_control","process_terminate",...fileRequests,"directory_list","device_hardware","system_logs","processes_list"].includes(a)) && !canHealth;
        return <div className={checked ? "read-row is-on" : "read-row"} key={a}>
          <label className="check">
            <input type="checkbox" value={a} disabled={locked || (unavailable && !checked)} checked={checked}
              onChange={() => setDraft({ ...current,
                actions: checked ? current.actions.filter((item) => item !== a) : [...current.actions, a],
              })} />
            <CodeLabel raw={a} />
          </label>
          {!checked ? <span className="hint">{t(unavailable && device ? "code.denied_health_unsupported" : "access.deny")}</span>
            : (canProposeOperation(a) || a === "config_update" || a === "command_run") ? <span className="hint">{t(canProposeOperation(a) ? "ops.scopeHint" : a === "command_run" ? "cmd.share" : "access.write")}</span>
            : a === "service_health" && !services.length ? <a href="#wl">{t("access.noServices")}</a>
            : <div className="read-choices">
              {(a === "directory_list" || fileRequests.includes(a)) && <DirectoryScope key={scope} deviceId={deviceId} rule={lookup(a)} disabled={locked} onChange={change} />}
              {fileRequests.includes(a) ? <span className="hint">{t("m3.askFile")}</span> : rulesFor(a).map((rule) => <ModeSelect key={rule.service ?? a} rule={rule} disabled={locked} onChange={change} />)}
              {a === "service_health" && <span className="hint">{t("access.exact")}</span>}
            </div>}
        </div>;
      })}
    </div>
    {current.actions.includes("system_health") && <span className="hint">{t("grant.health")}</span>}
    <div className="read-footer">
      <span className="hint">{t(current.actions.length ? "access.hint" : "grant.actions.required")}</span>
      <button type="button" className="btn btn-primary" disabled={locked || !current.actions.length || !draft || current.actions.some((a) => (fileRequests.includes(a) || a === "directory_list") && !lookup(a).rootId)}
        onClick={() => save(current.actions, {
          expectedVersion: grant?.policyVersion ?? "",
          rules: current.actions.flatMap(rulesFor),
        })}>{t("grant.save")}</button>
    </div>
  </div>;
}
