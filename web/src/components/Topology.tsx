import { Batch } from "./Operations";
import { memo, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { fetchConnectionActivity, type ConnectionActivity } from "../api";
import { formatStamp } from "../format";
import { useLang, useT, type Translate } from "../i18n";
import type { AgentClient, AgentGrant, AuditEvent, Device, DevicePolicy, OnboardDevice } from "../types";
import { meridians, sigil } from "./BrandMark";
import { labelFor } from "./CodeLabel";
import { DeviceStatus, deviceStatus, isConnected } from "./DeviceStatus";
import { Hardware } from "./Hardware";
import { ShieldIcon } from "./Icons";
import { GroupEditor, type MoveGroup } from "./GroupEditor";
import { issueLabel, useMapFilters } from "./MapFilters";
import { orderedDevices } from "./useDeviceView";
import type { CardInspections } from "./QuickInspection";
import { grantedActions, GrantSummary, useAccessTime } from "./ReadAccess";
import type { Tab } from "./Workspace";

export type TopoClient = Pick<AgentClient, "id" | "code" | "displayName" | "defaultConnection" | "revoked" | "paused">;
type Grant = Pick<AgentGrant, "clientId" | "deviceId" | "revoked" | "actions" | "accessRules">;
type Unit = Device | OnboardDevice;
type Tone = "managed" | "idle" | "offline" | "paused";
interface Props<D extends Unit> {
  groupBusy?: boolean;
  moveGroup?: MoveGroup;
  clients: TopoClient[];
  devices: D[];
  pins: string[];
  togglePin: (id: string) => void;
  deviceId: string;
  selectDevice: (id: string) => void;
  renderDevice: (device: D) => ReactNode;
  onAccess?: (deviceId: string, clientId?: string) => void;
  grants: Grant[];
  events: AuditEvent[];
  policies?: DevicePolicy[];
  checks?: CardInspections;
  covered?: boolean;
  working?: string;
  stale: boolean;
  emergencyStop: boolean;
  keyringBlocked: boolean;
  auditBroken: boolean;
  pendingApprovals: number;
  navigate: (tab: Tab) => void;
}

const nameOf = (d: Unit) => ("alias" in d ? d.alias : d.hostname) || d.code;
function agentName(t: Translate, c: TopoClient) {
  // A default credential may be shared by external apps. It does not tell
  // us which app is on the other end, so identify the configured connection.
  return c.defaultConnection && c.displayName === "HomeTower" ? t("mcp.default") : c.displayName || c.code;
}

// Only the open, visible local map samples the in-process registry. The map
// never asks a device to refresh its state, or promotes audit history to live.
function useActivity(enabled: boolean) {
  const [snapshot, setSnapshot] = useState<ConnectionActivity[] | null>();
  useEffect(() => {
    if (!enabled) {
      setSnapshot(undefined);
      return;
    }
    let timer: number;
    let current: AbortController | undefined;
    async function poll() {
      const request = new AbortController();
      current = request;
      const limit = window.setTimeout(() => request.abort(), 2500);
      try {
        const { operations } = await fetchConnectionActivity(request.signal);
        if (current === request) {
          if (!Array.isArray(operations)) setSnapshot(null);
          else setSnapshot(last => last?.length === 0 && operations.length === 0 ? last : operations);
        }
      } catch {
        if (current === request) setSnapshot(null);
      } finally {
        window.clearTimeout(limit);
        if (current === request) timer = window.setTimeout(poll, 1000);
      }
    }
    const cancel = () => {
      current?.abort();
      current = undefined;
      window.clearTimeout(timer);
    };
    const resume = () => {
      cancel();
      setSnapshot(undefined);
      if (!document.hidden) void poll();
    };
    document.addEventListener("visibilitychange", resume);
    resume();
    return () => {
      cancel();
      document.removeEventListener("visibilitychange", resume);
    };
  }, [enabled]);
  return enabled ? snapshot : undefined;
}

// A tilted wireframe station mark. The longitude sweep and the orange orbit
// are decorative. Only the small moving points on wires mean active work.
const Station = memo(function Station() {
  const id = useId();
  return <svg className="cm-sphere" viewBox="-144 -114 288 228" aria-hidden="true" fill="none">
    <defs>
      <radialGradient id={id + "halo"}>
        <stop offset="0" stopColor="var(--paper)" />
        <stop offset=".83" stopColor="var(--brand)" stopOpacity=".035" />
        <stop offset="1" stopColor="var(--brand)" stopOpacity=".22" />
      </radialGradient>
      <linearGradient id={id + "metal"} x2="0" y2="1">
        <stop stopColor="#fcfff2"/><stop offset=".41" stopColor="#9ac4ac"/>
        <stop offset=".45" stopColor="#45695c"/><stop offset=".48" stopColor="#f3fff6"/>
        <stop offset=".82" stopColor="#b4ffb7"/><stop offset="1" stopColor="#51e979"/>
      </linearGradient>
    </defs>
    <g stroke="currentColor">
      <path opacity=".6" d="M0-114v10M0 104v10"/>
      <circle r="106" strokeWidth="3" strokeDasharray="1 6.4" opacity=".42"/>
      <circle r="96" fill={`url(#${id}halo)`} strokeWidth="1.7"/>
      <g transform="rotate(17)" strokeWidth="1.15">
        {meridians.map((i) => <path key={i} d="M0-96A96 96 0 0 1 0 96"
          className="cm-longitude" transform={`scale(${Math.sin(Math.PI * (i / 14 - 0.5))} 1)`}
          opacity=".68" vectorEffect="non-scaling-stroke" />)}
        {[-89,-79,-63,-44,-22,0,22,44,63,79,89].map(y =>
          <path key={y} d={`M${-Math.sqrt(9216 - y * y)} ${y}h${2 * Math.sqrt(9216 - y * y)}`} opacity=".66"/>)}
      </g>
    </g>
    <g transform="rotate(-21)" stroke="var(--signal)">
      <path d="M-92 -22C-151 -16 -154 11 -96 20C-34 30 78 26 117 14S139 -14 92 -22" strokeWidth="3.25"/>
      <path d="M-114 19Q-64 36 45 29" opacity=".8"/>
      <rect x="106" y="11" width="11" height="11" fill="var(--signal)" stroke="var(--paper)" strokeWidth="2"/>
    </g>
    <g transform="translate(-58 -40) scale(.9)" strokeLinejoin="round">
      <path d={sigil} transform="translate(-3 5)" fill="var(--paper)" stroke="var(--paper)" strokeWidth="7"/>
      <path d={sigil} fill={`url(#${id}metal)`} stroke="var(--paper)" strokeWidth="3"/>
      <path d={sigil} fill="none" stroke="#edffeb" strokeWidth=".65"/>
    </g>
  </svg>;
});

function Terminal() {
  return <svg className="cm-terminal" viewBox="0 0 68 60" fill="none" stroke="currentColor" strokeWidth="1.65" aria-hidden="true">
    <path d="M9 21l6-6h38l6 6v23l-6 6H15l-6-6zM9 24H4v15h5m50-15h5v15h-5M34 15V6M16 23h36v15H16z"/>
    <path d="M25 27v7m18-7v7M22 44h24M19 55h30" strokeWidth="3"/>
    <path d="M31 2h6v6h-6z" stroke="none" fill="var(--signal)"/>
  </svg>;
}

interface Node {
  id: string;
  tone: Tone;
  busy: boolean;
  dim: boolean;
  content: ReactNode;
}

function Bank({ side, nodes, selected, select, empty }: {
  side: "agents" | "devices"; nodes: Node[]; selected?: string;
  select: (id: string) => void; empty: string;
}) {
  const t = useT();
  const agents = side === "agents";
  return <section className="cm-bank" data-side={side} aria-label={t(agents ? "topo.clients" : "topo.devices")}>
    <h3><span>{agents ? "01" : "03"}</span>{t(agents ? "topo.clients" : "topo.devices")} <b aria-live="polite">{nodes.length}</b></h3>
    <div className="cm-rows">
      {!nodes.length && <p className="cm-empty">{empty}</p>}
      {nodes.map(n => <button type="button" className="cm-node" key={n.id} data-tone={n.tone}
        data-dim={n.dim} data-busy={n.busy} aria-pressed={n.id === selected} onClick={() => select(n.id)}>
        {n.content}
        <span className="cm-chevron" aria-hidden="true">{n.id === selected ? "−" : "+"}</span>
      </button>)}
      <svg className="cm-wires" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true" fill="none">
        {nodes.map((n, i) => {
          const y = 100 * (i + .5) / nodes.length;
          const hub = 50;
          const line = agents ? `M0 ${y} C42 ${y} 46 ${hub} 100 ${hub}` : `M0 ${hub} C54 ${hub} 58 ${y} 100 ${y}`;
          return <g key={n.id} data-tone={n.tone} data-dim={n.dim}>
            <path d={line} vectorEffect="non-scaling-stroke"/>
            {n.busy && <path className="cm-pulse" d={line} vectorEffect="non-scaling-stroke" pathLength="100"/>}
          </g>;
        })}
      </svg>
    </div>
  </section>;
}

function MapDetail<D extends Unit>({
  device, rows, events, clients, checks, renderDevice, navigate, pins, togglePin, working, close, onAccess, agent,
}: {
  agent?: TopoClient;
  device: D; rows: { client: TopoClient; grant: Grant; policy?: DevicePolicy }[];
  close: () => void;
} & Pick<Props<D>, "events" | "clients" | "checks" | "renderDevice" | "navigate" | "pins" | "togglePin" | "working" | "onAccess">) {
  const t = useT();
  const lang = useLang();
  const ref = useRef<HTMLElement>(null);
  useEffect(() => {
    const panel = ref.current;
    if (!panel) return;
    panel.focus({ preventScroll: true });
    panel.scrollIntoView?.({ block: "start" });
  }, [device.id]);
  const history = events.filter(e => device.code && e.deviceCode === device.code && e.resultCode)
    .sort((a,b) => Date.parse(b.time) - Date.parse(a.time)).slice(0, 3);
  return <section ref={ref} className="cm-detail" tabIndex={-1} aria-label={nameOf(device)}>
    <header>
      <strong><bdi>{nameOf(device)}</bdi></strong>
      <span>{device.code}</span>
      <button className="pin" type="button" title={t("ui.pin")} aria-label={t("ui.pin")}
        aria-pressed={pins.includes(device.id)} onClick={() => togglePin(device.id)}>
        {pins.includes(device.id) ? "★" : "☆"}
      </button>
      <button type="button" aria-label={t("common.close")} onClick={close}>×</button>
    </header>
    <div className="cm-columns">
      <section className="cm-controls" data-working={working === device.id}>{renderDevice(device)}</section>
      <section>
        <h4>{t("detail.authorization")} {onAccess &&
          <button type="button" onClick={() => onAccess(device.id, agent?.revoked ? undefined : agent?.id)}>
            {t("topo.access")} ↗
          </button>}</h4>
        {rows.length ? rows.map(({ client, grant, policy }) => <div key={client.id} className="cm-grant">
          <bdi>{agentName(t, client)}</bdi>
          {client.paused && <span> · {t("vault.paused")}</span>}
          {checks ? <GrantSummary grant={grant} policy={policy}/> :
            <p>{grant.actions.map(a => labelFor(t, "action", a)).join(" · ")}</p>}
        </div>) : <p>{t("detail.authorization.none")}</p>}
      </section>
      <section>
        <h4>{t("topo.recent")} <button type="button" onClick={() => navigate("audit")}>{t("audit.title")} ↗</button></h4>
        {history.length ? history.map(e => {
          const who = clients.find(c => c.code === e.clientCode);
          return <div className="cm-event" key={e.id}>
            <span>{labelFor(t, "action", e.action)} · {labelFor(t, "result", e.resultCode)}</span>
            <small>{who ? agentName(t, who) : e.clientCode === "operator" ? "HomeTower" : e.clientCode} · {formatStamp(e.time, lang)}</small>
          </div>;
        }) : <p>{t("audit.empty")}</p>}
      </section>
    </div>
  </section>;
}

export default function Topology<D extends Unit>(props: Props<D>) {
  const { clients, grants, devices, policies, stale, checks, pendingApprovals, navigate,
    emergencyStop, keyringBlocked, auditBroken } = props;
  const t = useT();
  const [agentId, setAgent] = useState("");
  const { deviceId, selectDevice: setDevice, pins } = props;
  // Filtering changes only the device bank. Scope and activity calculations
  // must keep using the complete inventory, including hidden devices.
  const root = useRef<HTMLDivElement>(null);
  const jumpToDevices = () => {
    const bank = root.current?.querySelector<HTMLElement>('[data-side="devices"]');
    bank?.querySelector("button")?.focus({ preventScroll: true });
    bank?.scrollIntoView?.({ block: "start" });
  };
  const { visible, compact, toolbar } = useMapFilters(devices, () => setDevice(""), jumpToDevices);
  const agent = clients.find(c => c.id === agentId);
  const device = visible.find(d => d.id === deviceId);
  useEffect(() => {
    if (deviceId && !device) setDevice("");
  }, [deviceId, device, setDevice]);
  const now = useAccessTime(grants);
  const stopped = emergencyStop || stale;
  const snapshot = useActivity(!!checks && !stopped && !props.covered);
  const active = snapshot ?? [];
  const byClient = new Map(clients.map(c => [c.id, c]));
  const byDevice = new Map(devices.map(d => [d.id, d]));
  const policyMap = new Map(policies?.map(p => [p.deviceId, p]));
  // IDs are authoritative. Names and display codes can be shared or changed.
  const scopes = grants.flatMap(g => {
    const client = byClient.get(g.clientId);
    const d = byDevice.get(g.deviceId);
    if (!client || client.revoked || !d || d.adoption !== "managed" || g.revoked) return [];
    const policy = policyMap.get(d.id);
    const actions = checks ? grantedActions(g, policy, now) : g.actions;
    return actions.length ? [{ client, device: d, grant: { ...g, actions }, policy }] : [];
  });
  const access = scopes.filter(s => !s.client.paused && !("paused" in s.device && s.device.paused));
  const selectedIDs = new Set(access.filter(s => s.client === agent).map(s => s.device.id));
  const suspendedIDs = new Set(scopes.filter(s => s.client === agent && !selectedIDs.has(s.device.id)).map(s => s.device.id));
  const selectedAgents = new Set(access.filter(s => s.device === device).map(s => s.client.id));
  const counts = (values: string[]) => {
    const index = new Map<string, number>();
    for (const key of values) index.set(key, (index.get(key) ?? 0) + 1);
    return (key: string) => index.get(key) ?? 0;
  };
  const accessCount = counts(access.map(s => s.client.id));
  const clientNames = counts(clients.map(c => agentName(t, c)));
  const deviceNames = counts(devices.map(nameOf));
  const actor = (op: ConnectionActivity) => {
    const client = op.clientId && byClient.get(op.clientId);
    return client ? agentName(t, client) : op.clientId ? t("common.unknown") : t(op.scheduled ? "topo.auto" : "topo.operator");
  };
  const clientNodes: Node[] = clients.map(c => {
    const count = accessCount(c.id);
    const busy = !c.paused && !c.revoked && active.some(op => op.clientId === c.id);
    const name = agentName(t, c);
    return {
      id: c.id, busy,
      dim: agent ? c !== agent : !!device && !selectedAgents.has(c.id),
      tone: emergencyStop || c.paused ? "paused" : !count || c.revoked ? "idle" : stale ? "offline" : "managed",
      content: <>
        <Terminal/>
        <span className="cm-text">
          <span className="cm-type">MCP{c.defaultConnection && " · " + (name === c.displayName ? t("mcp.default") : c.displayName)}
            {clientNames(name) > 1 && " · " + c.code}</span>
          <strong><bdi>{name}</bdi></strong>
          <span className="cm-state">{c.revoked ? t("vault.revoked") : c.paused ? t("vault.paused") :
            !count ? t("topo.no") : t("topo.scope", { count })}</span>
          {busy && <span className="cm-current">{t("topo.active")}</span>}
        </span>
      </>,
    };
  });
  const deviceNodes: Node[] = orderedDevices(visible, pins).map(d => {
    const status = deviceStatus(t, d);
    const card = "inspectionCard" in d ? d.inspectionCard : undefined;
    const allowed = selectedIDs.has(d.id);
    const paused = emergencyStop || status.state === "paused";
    const ops = paused ? [] : active.filter(op => op.deviceId === d.id);
    const busy = ops.length > 0;
    const kind = "alias" in d ? d.sshProfile === "openwrt" ? "router" :
      d.osFamily === "linux" ? "computer" : d.osFamily : d.platform;
    const issue = issueLabel(t, d);
    const tone: Tone = paused ? "paused" : issue ? "offline" : d.adoption !== "managed" || status.state === "unknown" ? "idle" :
      stale ? "offline" : "managed";
    return {
      id: d.id, busy,
      dim: !!agent && !allowed, tone,
      content: <>
        <Hardware kind={kind} online={isConnected(d) && !paused}/>
        <span className="cm-text">
          <span className="cm-type">
            {"protocol" in d ? t(`dev.protocol.${d.protocol}`) : d.platform}
            {card && " · " + t("topo.mode", { mode: t(`inspect.${card.mode}`) })}
            {deviceNames(nameOf(d)) > 1 && " · " + d.code}
          </span>
          <strong>{pins.includes(d.id) && <span className="star" aria-hidden="true">★ </span>}<bdi>{nameOf(d)}</bdi></strong>
          <span className="cm-address"><bdi>{d.address}</bdi>{"group" in d && d.group && <> · <bdi>{d.group}</bdi></>}</span>
          <DeviceStatus status={status} />
          {issue && issue !== t("dev.offline") && <span className="cm-issue">{issue}</span>}
          {agent && <span className="cm-permit">{t(allowed ? "topo.yes" : suspendedIDs.has(d.id) ? "vault.paused" : "topo.no")}</span>}
          {busy ? ops.map((op, i) => <span key={i} className="cm-current">{actor(op)} · {labelFor(t, "action", op.action)}</span>) :
            !paused && checks?.phases[d.id] === "running" && <span className="cm-current">{t("inspect.running")}</span>}
        </span>
      </>,
    };
  });

  const focusNode = (side: string) => {
    root.current?.querySelector<HTMLButtonElement>('[data-side="' + side + '"] [aria-pressed="true"]')?.focus();
  };
  const reset = () => {
    focusNode(device ? "devices" : "agents");
    setAgent("");
    setDevice("");
  };
  const state = emergencyStop ? t("stop.engaged") : stale ? t("topo.unavailable") :
    auditBroken ? t("topo.gate.audit") : keyringBlocked ? t("topo.gate.keyring") : t("stop.released");
  return <div className="cm" ref={root} data-compact={compact} data-stop={emergencyStop} onKeyDown={e => {
    if (e.key === "Escape" && !e.nativeEvent.isComposing && (agent || device) &&
      !(e.target as HTMLElement).closest("input, select, textarea, [contenteditable]")) {
      e.stopPropagation();
      reset();
    }
  }}>
    {toolbar}
    {props.moveGroup && <GroupEditor move={props.moveGroup} disabled={!!props.groupBusy || stale || auditBroken || emergencyStop}
      devices={visible.filter((d): d is D & OnboardDevice => "alias" in d)}
      groups={[...new Set(devices.flatMap(d => "group" in d && d.group ? [d.group] : []))].sort()} />}
    {props.moveGroup && <Batch disabled={!!props.groupBusy || stale || auditBroken || emergencyStop} devices={visible.filter((d): d is D & OnboardDevice => "alias" in d)} />}
    <div className="cm-grid">
      <Bank nodes={clientNodes} side="agents" selected={agent?.id} empty={t("topo.none")}
        select={id => setAgent(agentId === id ? "" : id)}/>
      <section className="cm-hub">
        <h3><span>02</span>{t("topo.hub")}</h3>
        <Station/>
        <strong>HomeTower</strong>
        <span className="cm-activity" role="status" data-live={!!active.length}>
          {emergencyStop ? t("stop.engaged") : stale || snapshot === null ? t("topo.unavailable") :
            active.length ? t("topo.active") + " · " + active.length :
            checks && snapshot === undefined ? "…" : t("topo.quiet")}
        </span>
      </section>
      <Bank nodes={deviceNodes} side="devices" selected={device?.id} empty={t(devices.length ? "disc.emptyFiltered" : "ld.empty")}
        select={id => setDevice(deviceId === id ? "" : id)}/>
    </div>
    <div className="cm-key">
      {(["managed","idle","offline","paused","active"] as const).map(k =>
        <span key={k} data-tone={k}><i aria-hidden="true"/>{t(`topo.${k}`)}</span>)}
    </div>
    {agent && <div className="cm-filter">
      <span role="status"><bdi>{agentName(t, agent)}</bdi> · {agent.revoked ? t("vault.revoked") : agent.paused ?
        t("vault.paused") : t("topo.scope", { count: selectedIDs.size })}</span>
      {props.onAccess && !agent.revoked && !device && <button type="button" onClick={() => props.onAccess?.("", agent.id)}>
        {t("topo.access")} ↗
      </button>}
      <button type="button" onClick={reset}>{t("topo.all")} ×</button>
    </div>}
    {device && <MapDetail key={device.id} {...props} agent={agent} device={device} rows={scopes.filter(s => s.device === device)}
      close={() => { focusNode("devices"); setDevice(""); }}/>}
    <footer className="cm-safety" data-alert={stopped || keyringBlocked || auditBroken}>
      <span><ShieldIcon width={20} height={20}/>{state}</span>
      <button type="button" onClick={() => navigate("approvals")}>{t("tab.pending")} <b>{pendingApprovals}</b> ↗</button>
      <button type="button" onClick={() => navigate("safety")}>{t("ui.safety")} ↗</button>
    </footer>
  </div>;
}
