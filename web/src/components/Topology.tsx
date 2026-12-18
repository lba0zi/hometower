import { useT } from "../i18n";
import type { AdoptionState, Reachability } from "../types";

export interface TopoClient {
  code: string;
  revoked: boolean;
}

export interface TopoDevice {
  code: string;
  reachability: Reachability;
  adoption?: AdoptionState;
}

interface TopologyProps {
  clients: TopoClient[];
  devices: TopoDevice[];
  emergencyStop: boolean;
  keyringBlocked: boolean;
  auditBroken: boolean;
  policyVersion: string;
  pendingApprovals: number;
}

/* The whole figure is hand drawn inline SVG. Colours come from CSS classes, so
 * a state change is a class change and never an inline style. */

const VB_W = 920;
const VB_H = 404;
const MID_Y = 208;

const CLIENT_X = 18;
const CLIENT_W = 178;
const CLIENT_H = 44;
const CLIENT_GAP = 14;
const MAX_CLIENTS = 3;

const GATE_X = 262;
const GATE_W = 208;
const GATE_H = 92;

const STOP_X = 506;
const STOP_W = 180;
const STOP_H = 78;

const DEV_X = 724;
const DEV_W = 178;
const DEV_H = 40;
const DEV_GAP = 12;
const MAX_DEVICES = 4;

type Tone = "ok" | "warn" | "stop" | "idle" | "brand";
type LinkTone = "live" | "cut" | "idle" | "offline";

function rows(count: number, height: number, gap: number): number[] {
  if (count <= 0) {
    return [];
  }
  const total = count * height + (count - 1) * gap;
  const start = MID_Y - total / 2;
  return Array.from({ length: count }, (_, index) => start + index * (height + gap));
}

function clip(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

function curve(x1: number, y1: number, x2: number, y2: number): string {
  const dx = (x2 - x1) / 2;
  return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
}

interface NodeProps {
  x: number;
  y: number;
  w: number;
  h: number;
  tone: Tone;
  title: string;
  sub?: string;
}

function Node({ x, y, w, h, tone, title, sub }: NodeProps) {
  const cy = y + h / 2;
  return (
    <g className={`node ${tone}`}>
      <rect className="node-halo" x={x - 4} y={y - 4} width={w + 8} height={h + 8} rx={17} />
      <rect className="node-box" x={x} y={y} width={w} height={h} rx={13} />
      <circle className="node-dot" cx={x + 17} cy={cy} r={4} />
      {sub === undefined ? (
        <text className="node-title" x={x + 30} y={cy + 4}>
          {title}
        </text>
      ) : (
        <>
          <text className="node-title" x={x + 30} y={cy - 2}>
            {title}
          </text>
          <text className="node-sub" x={x + 30} y={cy + 14}>
            {sub}
          </text>
        </>
      )}
    </g>
  );
}

export default function Topology({
  clients,
  devices,
  emergencyStop,
  keyringBlocked,
  auditBroken,
  policyVersion,
  pendingApprovals,
}: TopologyProps) {
  const t = useT();

  const shownClients = clients.slice(0, MAX_CLIENTS);
  const hiddenClients = clients.length - shownClients.length;
  const shownDevices = devices.slice(0, MAX_DEVICES);
  const hiddenDevices = devices.length - shownDevices.length;

  const clientRows = rows(Math.max(shownClients.length, 1), CLIENT_H, CLIENT_GAP);
  const deviceRows = rows(Math.max(shownDevices.length, 1), DEV_H, DEV_GAP);

  const gateBlocked = keyringBlocked || auditBroken;
  const gateTone: Tone = gateBlocked ? "stop" : pendingApprovals > 0 ? "warn" : "ok";
  const stopTone: Tone = emergencyStop ? "stop" : "ok";

  const gateSub = keyringBlocked
    ? t("topo.gate.keyring")
    : auditBroken
      ? t("topo.gate.audit")
      : pendingApprovals > 0
        ? t("topo.gate.pending", { count: pendingApprovals })
        : t("topo.gate.clear");

  const gateY = MID_Y - GATE_H / 2;
  const stopY = MID_Y - STOP_H / 2;

  return (
    <div className="topo-wrap">
      <svg
        className="topo"
        viewBox={`0 0 ${VB_W} ${VB_H}`}
        role="img"
        aria-label={t("topo.title")}
        preserveAspectRatio="xMidYMid meet"
      >
        <text className="node-label" x={CLIENT_X + 2} y={34}>
          {t("topo.col.clients")}
        </text>
        <text className="node-label" x={GATE_X + 2} y={34}>
          {t("topo.col.gate")}
        </text>
        <text className="node-label" x={STOP_X + 2} y={34}>
          {t("topo.col.stop")}
        </text>
        <text className="node-label" x={DEV_X + 2} y={34}>
          {t("topo.col.devices")}
        </text>

        {/* client to gate links */}
        {shownClients.map((client, index) => {
          const y = (clientRows[index] ?? 0) + CLIENT_H / 2;
          const tone: LinkTone = client.revoked ? "idle" : "live";
          return (
            <path
              key={`link-${client.code}`}
              className={`topo-link ${tone}`}
              d={curve(CLIENT_X + CLIENT_W, y, GATE_X, MID_Y)}
            />
          );
        })}

        {/* gate to stop link */}
        <path
          className={`topo-link ${gateBlocked ? "cut" : "live"}`}
          d={curve(GATE_X + GATE_W, MID_Y, STOP_X, MID_Y)}
        />

        {/* stop to device links */}
        {shownDevices.map((device, index) => {
          const y = (deviceRows[index] ?? 0) + DEV_H / 2;
          const offline = device.reachability === "offline";
          const tone: LinkTone =
            emergencyStop || gateBlocked ? "cut" : offline ? "offline" : device.reachability === "online" ? "live" : "idle";
          return (
            <path
              key={`link-${device.code}`}
              className={`topo-link ${tone}`}
              d={curve(STOP_X + STOP_W, MID_Y, DEV_X, y)}
            />
          );
        })}

        {/* client nodes */}
        {shownClients.length === 0 ? (
          <Node
            x={CLIENT_X}
            y={clientRows[0] ?? 0}
            w={CLIENT_W}
            h={CLIENT_H}
            tone="idle"
            title={t("topo.clients.none")}
          />
        ) : (
          shownClients.map((client, index) => (
            <Node
              key={client.code}
              x={CLIENT_X}
              y={clientRows[index] ?? 0}
              w={CLIENT_W}
              h={CLIENT_H}
              tone={client.revoked ? "idle" : "ok"}
              title={clip(client.code, 20)}
              sub={client.revoked ? t("topo.client.revoked") : undefined}
            />
          ))
        )}
        {hiddenClients > 0 && (
          <text className="node-sub" x={CLIENT_X + 4} y={(clientRows[clientRows.length - 1] ?? 0) + CLIENT_H + 18}>
            {t("topo.clients.more", { count: hiddenClients })}
          </text>
        )}

        {/* the policy and one time approval gate */}
        <Node
          x={GATE_X}
          y={gateY}
          w={GATE_W}
          h={GATE_H}
          tone={gateTone}
          title={clip(policyVersion === "" ? t("common.unknown") : policyVersion, 22)}
          sub={gateSub}
        />

        {/* the emergency stop */}
        <Node
          x={STOP_X}
          y={stopY}
          w={STOP_W}
          h={STOP_H}
          tone={stopTone}
          title={t("topo.col.stop")}
          sub={emergencyStop ? t("topo.stop.engaged") : t("topo.stop.released")}
        />

        {/* managed device nodes */}
        {shownDevices.length === 0 ? (
          <Node
            x={DEV_X}
            y={deviceRows[0] ?? 0}
            w={DEV_W}
            h={DEV_H}
            tone="idle"
            title={t("topo.device.none")}
          />
        ) : (
          shownDevices.map((device, index) => {
            const retired = device.adoption === "revoked" || device.adoption === "unsupported";
            const tone: Tone = retired
              ? "idle"
              : device.reachability === "online"
                ? "ok"
                : device.reachability === "offline"
                  ? "warn"
                  : "idle";
            const sub =
              device.reachability === "online"
                ? t("dev.online")
                : device.reachability === "offline"
                  ? t("dev.offline")
                  : t("dev.unknownReach");
            return (
              <Node
                key={device.code}
                x={DEV_X}
                y={deviceRows[index] ?? 0}
                w={DEV_W}
                h={DEV_H}
                tone={tone}
                title={clip(device.code, 18)}
                sub={sub}
              />
            );
          })
        )}
        {hiddenDevices > 0 && (
          <text className="node-sub" x={DEV_X + 4} y={(deviceRows[deviceRows.length - 1] ?? 0) + DEV_H + 18}>
            {t("topo.device.more", { count: hiddenDevices })}
          </text>
        )}
      </svg>

      <div className="topo-legend">
        <span className="legend-item">
          <span className="legend-swatch" /> {t("topo.legend.live")}
        </span>
        <span className="legend-item">
          <span className="legend-swatch cut" /> {t("topo.legend.cut")}
        </span>
        <span className="legend-item">
          <span className="legend-swatch offline" /> {t("topo.legend.offline")}
        </span>
        <span className="legend-item">
          <span className="legend-swatch idle" /> {t("topo.legend.idle")}
        </span>
      </div>
    </div>
  );
}
