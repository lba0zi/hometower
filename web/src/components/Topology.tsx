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
const VB_H = 266;
const MID_Y = 141;

const CLIENT_X = 18;
const CLIENT_W = 190;
const CLIENT_H = 44;
const CLIENT_GAP = 14;
const MAX_CLIENTS = 3;

const GATE_X = 250;
const GATE_W = 218;
const GATE_H = 92;

const STOP_X = 500;
const STOP_W = 188;
const STOP_H = 78;

const DEV_X = 720;
const DEV_W = 182;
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

/* Wide CJK and full-width glyphs count as two half-width units so long
 * translated labels are clipped before they can touch a neighbouring node. */
function glyphWidth(ch: string): number {
  const code = ch.codePointAt(0) ?? 0;
  if (
    (code >= 0x1100 && code <= 0x115f) ||
    (code >= 0x2e80 && code <= 0xa4cf) ||
    (code >= 0xac00 && code <= 0xd7a3) ||
    (code >= 0xf900 && code <= 0xfaff) ||
    (code >= 0xfe30 && code <= 0xfe4f) ||
    (code >= 0xff00 && code <= 0xff60) ||
    (code >= 0xffe0 && code <= 0xffe6)
  ) {
    return 2;
  }
  return 1;
}

function visualWidth(value: string): number {
  let total = 0;
  for (const ch of value) {
    total += glyphWidth(ch);
  }
  return total;
}

function clip(value: string, max: number): string {
  if (visualWidth(value) <= max) {
    return value;
  }
  let out = "";
  let width = 0;
  const limit = Math.max(1, max - 1);
  for (const ch of value) {
    const next = glyphWidth(ch);
    if (width + next > limit) {
      break;
    }
    out += ch;
    width += next;
  }
  return `${out}…`;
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
  /* Text starts at x + 30 and keeps a right margin; the title is 12.5px and
     the subtitle 10.5px, so half-width units map to pixels conservatively. */
  const titleMax = Math.max(8, Math.floor((w - 42) / 6.9));
  const subMax = Math.max(8, Math.floor((w - 42) / 5.6));
  const shownTitle = clip(title, titleMax);
  const shownSub = sub === undefined ? undefined : clip(sub, subMax);
  return (
    <g className={`node ${tone}`}>
      <rect className="node-halo" x={x - 4} y={y - 4} width={w + 8} height={h + 8} rx={17} />
      <rect className="node-box" x={x} y={y} width={w} height={h} rx={13} />
      <circle className="node-dot" cx={x + 17} cy={cy} r={4} />
      {shownSub === undefined ? (
        <text className="node-title" x={x + 30} y={cy + 4}>
          {shownTitle}
        </text>
      ) : (
        <>
          <text className="node-title" x={x + 30} y={cy - 2}>
            {shownTitle}
          </text>
          <text className="node-sub" x={x + 30} y={cy + 14}>
            {shownSub}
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

  /* Column headers are 9px uppercase with tracking; keep each one inside the
     gap to the next column. */
  const colClients = clip(t("topo.col.clients"), 31);
  const colGate = clip(t("topo.col.gate"), 34);
  const colStop = clip(t("topo.col.stop"), 30);
  const colDevices = clip(t("topo.col.devices"), 27);

  return (
    <div className="topo-wrap">
      <div className="map" tabIndex={0} role="region" aria-label={t("topo.sub")}>
        <svg
          className="topo"
          viewBox={`0 0 ${VB_W} ${VB_H}`}
          role="img"
          aria-label={t("topo.title")}
          preserveAspectRatio="xMidYMid meet"
        >
          <text className="node-label" x={CLIENT_X + 2} y={21}>
            {colClients}
          </text>
          <text className="node-label" x={GATE_X + 2} y={21}>
            {colGate}
          </text>
          <text className="node-label" x={STOP_X + 2} y={21}>
            {colStop}
          </text>
          <text className="node-label" x={DEV_X + 2} y={21}>
            {colDevices}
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
              emergencyStop || gateBlocked
                ? "cut"
                : offline
                  ? "offline"
                  : device.reachability === "online"
                    ? "live"
                    : "idle";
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
              {clip(t("topo.clients.more", { count: hiddenClients }), 24)}
            </text>
          )}

          {/* the policy and one time approval gate */}
          <Node
            x={GATE_X}
            y={gateY}
            w={GATE_W}
            h={GATE_H}
            tone={gateTone}
            title={clip(policyVersion === "" ? t("common.unknown") : policyVersion, 24)}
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
            <Node x={DEV_X} y={deviceRows[0] ?? 0} w={DEV_W} h={DEV_H} tone="idle" title={t("topo.device.none")} />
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
              {clip(t("topo.device.more", { count: hiddenDevices }), 24)}
            </text>
          )}
        </svg>
      </div>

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
