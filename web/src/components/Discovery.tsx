import { DiscoveryWatch, type WatchProps } from "./DiscoveryWatch";
import { RouterGuide, routerHint, suggestedSSHPort } from "./RouterGuide";
import { Hardware } from "./Hardware";
import { useMemo, useState } from "react";
import type { DiscoveryLead, OSFamily } from "../types";
import { osFamilyLabel, useLang, useT } from "../i18n";
import type { MessageKey } from "../i18n";
import { formatStamp } from "../format";
import { DiscoveryScope } from "./DiscoveryScope";

interface DiscoveryProps {
  watch?: WatchProps;
  leads: DiscoveryLead[];
  discoveryEnabled: boolean;
  scanning?: boolean;
  scanFailed?: boolean;
  onSweepEnd?: () => Promise<boolean>;
  busy: boolean;
  onToggle: (enabled: boolean) => Promise<void>;
  onScan: () => Promise<void>;
  onRestore?: (id: string) => Promise<void>;
  onIgnore: (id: string) => Promise<void>;
  onUnsupported: (id: string, reason: string) => Promise<void>;
  onAdopt: (id: string, username: string, alias: string, profile?: "openwrt", port?: number) => Promise<void>;
  onCorrect: (
    id: string,
    correction: { alias?: string; group?: string; kind?: string; osFamily?: string },
  ) => Promise<void>;
}

type LeadFilter = "unnamed" | "all" | "identified" | "connectable";

const PAGE_SIZE = 12;

function serviceLabel(serviceType: string): string {
  switch (serviceType.toLowerCase()) {
    case "_ssh._tcp.local.":
      return "SSH";
    case "_sftp-ssh._tcp.local.":
      return "SFTP";
    case "_adb-tls-connect._tcp.local.":
      return "ADB TLS";
    case "_adb-tls-pairing._tcp.local.":
      return "ADB Pairing";
    case "_workstation._tcp.local.":
      return "Workstation";
    case "_smb._tcp.local.":
      return "SMB";
    case "_rfb._tcp.local.":
      return "VNC";
    case "_http._tcp.local.":
      return "HTTP";
    case "_device-info._tcp.local.":
      return "Device Info";
    case "_airplay._tcp.local.":
      return "AirPlay";
    case "_googlecast._tcp.local.":
      return "Google Cast";
    default:
      return serviceType;
  }
}

function isADBLead(lead: DiscoveryLead): boolean {
  if (lead.protocolHint === "adb-tls" || lead.protocolHint === "adb-tcp") {
    return true;
  }
  const service = (lead.serviceType ?? "").toLowerCase();
  return service.includes("_adb-tls-");
}

function isFallbackDeviceName(name: string | undefined): boolean {
  const trimmed = (name ?? "").trim();
  if (trimmed === "" || trimmed === "局域网设备") {
    return true;
  }
  return trimmed.startsWith("局域网设备 (") || trimmed.endsWith(" 设备") || trimmed.includes(" 设备 (");
}

export function leadLabel(lead: DiscoveryLead): string {
  for (const candidate of [lead.alias, lead.deviceName, lead.hostname]) {
    const name = candidate?.trim();
    if (name && name !== lead.address && !isFallbackDeviceName(name)) return name;
  }
  return "";
}

export function needsName(lead: DiscoveryLead): boolean {
  return lead.state === "pending" && !leadLabel(lead);
}

function leadServices(lead: DiscoveryLead): string[] {
  if (lead.services !== undefined && lead.services.length > 0) {
    return lead.services;
  }
  return lead.serviceType !== "" ? [serviceLabel(lead.serviceType)] : [];
}

function isConnectableLead(lead: DiscoveryLead): boolean {
  const protocol = (lead.protocolHint ?? "").toLowerCase();
  if (protocol === "ssh" || protocol === "adb-tls" || protocol === "adb-tcp") {
    return true;
  }
  return leadServices(lead).some((service) => /\b(ssh|adb)\b/i.test(service) || service.toUpperCase().includes("ADB"));
}

export function isIdentifiedLead(lead: DiscoveryLead): boolean {
  const kind = lead.kindOverride || lead.deviceKind;
  return !!leadLabel(lead) || (!!kind && kind !== "unknown") || !!lead.osOverride || !!lead.osHint;
}

function isRandomizedLead(lead: DiscoveryLead): boolean {
  return lead.randomizedMac === true;
}

function leadTier(lead: DiscoveryLead): number {
  if ((lead.protocolHint ?? "") !== "") {
    return 0;
  }
  if (leadLabel(lead)) {
    return 1;
  }
  if ((lead.vendor ?? "").trim() !== "") {
    return 2;
  }
  if (lead.randomizedMac === true) {
    return 4;
  }
  return 3;
}

function compareDiscoveryLeads(a: DiscoveryLead, b: DiscoveryLead): number {
  const tierDiff = leadTier(a) - leadTier(b);
  if (tierDiff !== 0) {
    return tierDiff;
  }
  const linkedA = a.state === "adopted" ? 1 : 0;
  const linkedB = b.state === "adopted" ? 1 : 0;
  if (linkedA !== linkedB) {
    return linkedB - linkedA;
  }
  const servicesA = a.services?.length ?? 0;
  const servicesB = b.services?.length ?? 0;
  if (servicesA !== servicesB) {
    return servicesB - servicesA;
  }
  const nameA = (a.deviceName ?? "").trim().toLowerCase();
  const nameB = (b.deviceName ?? "").trim().toLowerCase();
  if (nameA !== nameB) {
    return nameA < nameB ? -1 : 1;
  }
  if (a.address !== b.address) {
    return a.address < b.address ? -1 : 1;
  }
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function matchesSearch(lead: DiscoveryLead, query: string): boolean {
  if (query === "") {
    return true;
  }
  const haystack = [
    lead.alias ?? "",
    lead.deviceName ?? "",
    lead.hostname ?? "",
    lead.vendor ?? "",
    lead.group ?? "",
    lead.address ?? "",
    lead.macPrefix ?? "",
    ...(lead.evidence ?? []),
    ...leadServices(lead),
  ]
    .join(" ")
    .toLowerCase();
  return haystack.includes(query);
}

function kindKey(kind: string | undefined): MessageKey {
  switch (kind) {
    case "computer":
    case "server":
    case "phone":
    case "tv":
    case "network":
      return `disc.kind.${kind}`;
    default:
      return "disc.kind.unknown";
  }
}

function stateKey(state: string): MessageKey {
  switch (state) {
    case "ignored":
      return "disc.state.ignored";
    case "unsupported":
      return "disc.state.unsupported";
    case "adopted":
      return "disc.state.adopted";
    default:
      return "disc.state.pending";
  }
}

function sourceLabel(source: string, t: ReturnType<typeof useT>): string {
  switch (source.toLowerCase()) {
    case "mdns":
      return t("disc.source.mdns");
    case "ssdp":
      return t("disc.source.ssdp");
    case "arp":
      return t("disc.source.arp");
    case "netbios":
      return t("disc.source.netbios");
    case "rdns":
      return t("disc.source.rdns");
    default:
      return source;
  }
}

export default function Discovery({
  watch,
  leads: records,
  discoveryEnabled,
  scanning = false,
  scanFailed = false,
  onSweepEnd,
  busy,
  onToggle,
  onScan,
  onRestore,
  onIgnore,
  onUnsupported,
  onAdopt,
  onCorrect,
}: DiscoveryProps) {
  const t = useT();
  const lang = useLang();
  const [routerPorts, setRouterPorts] = useState<Record<string, string | undefined>>({});
  const [users, setUsers] = useState<Record<string, string>>({});
  const [aliases, setAliases] = useState<Record<string, string>>({});
  const [filter, setFilter] = useState<LeadFilter>("all");
  const [hideRandomized, setHideRandomized] = useState<boolean>(false);
  const [query, setQuery] = useState<string>("");
  const [expanded, setExpanded] = useState<boolean>(false);
  const [groupFilter, setGroupFilter] = useState<string>("");
  const [editingId, setEditingId] = useState<string>("");
  const [editAlias, setEditAlias] = useState<string>("");
  const [editGroup, setEditGroup] = useState<string>("");
  const [editKind, setEditKind] = useState<string>("");
  const [editOS, setEditOS] = useState<string>("");

  const [history, setHistory] = useState(false);
  const hidden = useMemo(() => new Set(watch?.scope?.history), [watch?.scope?.history]);
  const leads = useMemo(() => history ? records.filter(l => hidden.has(l.id)) : records.filter(l => !hidden.has(l.id)), [history, records, hidden]);
  const last = watch?.scope?.last;
  const groups = useMemo(() => {
    const seen: string[] = [];
    for (const lead of leads) {
      const group = (lead.group ?? "").trim();
      if (group !== "" && !seen.includes(group)) {
        seen.push(group);
      }
    }
    return seen.sort((a, b) => a.localeCompare(b));
  }, [leads]);

  const openEditor = (lead: DiscoveryLead) => {
    setEditingId(lead.id);
    setEditAlias(lead.alias ?? "");
    setEditGroup(lead.group ?? "");
    setEditKind(lead.kindOverride ?? lead.deviceKind ?? "");
    setEditOS(lead.osOverride ?? lead.osHint ?? "");
  };

  const sorted = useMemo(() => [...leads].sort(compareDiscoveryLeads), [leads]);
  const unnamedCount = useMemo(() => sorted.filter(needsName).length, [sorted]);
  const identifiedCount = useMemo(() => sorted.filter(isIdentifiedLead).length, [sorted]);
  const connectableCount = useMemo(() => sorted.filter(isConnectableLead).length, [sorted]);
  const randomizedCount = useMemo(() => sorted.filter(isRandomizedLead).length, [sorted]);
  const normalizedQuery = query.trim().toLowerCase();
  const filtered = useMemo(
    () =>
      sorted.filter((lead) => {
        if (filter === "unnamed" && !needsName(lead)) return false;
        if (filter === "identified" && !isIdentifiedLead(lead)) {
          return false;
        }
        if (filter === "connectable" && !isConnectableLead(lead)) {
          return false;
        }
        if (hideRandomized && isRandomizedLead(lead)) {
          return false;
        }
        if (groupFilter !== "" && (lead.group ?? "").trim() !== groupFilter) {
          return false;
        }
        return matchesSearch(lead, normalizedQuery);
      }),
    [sorted, filter, hideRandomized, groupFilter, normalizedQuery],
  );
  const visible = expanded ? filtered : filtered.slice(0, PAGE_SIZE);

  const guard = async (run: () => Promise<void>) => {
    try {
      await run();
    } catch {
      /* the console already reported the refusal */
    }
  };

  const lastSeen = leads.reduce((latest, lead) => {
    const stamp = lead.lastDiscoveredAt || lead.discoveredAt;
    return !latest || Date.parse(stamp) > Date.parse(latest) ? stamp : latest;
  }, "");

  return (
    <article className="card discovery">
      <DiscoveryScope
        enabled={discoveryEnabled} manual={scanning} failed={scanFailed} busy={busy}
        last={last} count={leads.length} identified={identifiedCount} connectable={connectableCount}
        lastSeen={last ? formatStamp(last.at, lang) : lastSeen && formatStamp(lastSeen, lang)}
        onSweepEnd={onSweepEnd}
        onToggle={() => void guard(() => onToggle(!discoveryEnabled))}
        onScan={() => void guard(onScan)}
      />

      {watch && <DiscoveryWatch watch={watch} locked={busy || scanning || discoveryEnabled} />}
      {onRestore && records.some(l => l.state === "ignored") && <details>
        <summary>{t("disc.state.ignored")} · {records.filter(l => l.state === "ignored").length}</summary>
        {records.filter(l => l.state === "ignored").map(l => <div className="watch-tools" key={l.id}>
          <bdi>{leadLabel(l)}</bdi><code>{l.address}</code>
          <button type="button" className="btn btn-sm" disabled={busy || scanning}
            onClick={() => void guard(() => onRestore(l.id))}>{t("m1.restore")}</button>
        </div>)}
      </details>}
      {(hidden.size > 0 || history) && <label className="watch-history">
        <input type="checkbox" checked={history} onChange={e => {
          setHistory(e.currentTarget.checked);
          setGroupFilter(""); setFilter("all"); setExpanded(false); setQuery(""); setEditingId(""); setHideRandomized(false);
        }} />
        {t("watch.history")} ({hidden.size})
      </label>}
      {leads.length > 0 && (
        <>
          <div className="discovery-toolbar">
            <div className="discovery-filters" role="group" aria-label={t("disc.title")}>
              <button
                type="button"
                className={filter === "all" ? "filter-pill on" : "filter-pill"}
                aria-pressed={filter === "all"}
                onClick={() => {
                  setFilter("all");
                  setExpanded(false);
                }}
              >
                {t("disc.filter.all")} ({leads.length})
              </button>
              <button
                type="button"
                className={filter === "identified" ? "filter-pill on" : "filter-pill"}
                aria-pressed={filter === "identified"}
                onClick={() => {
                  setFilter("identified");
                  setExpanded(false);
                }}
              >
                {t("disc.filter.identified")} ({identifiedCount})
              </button>
              <button
                type="button"
                className={filter === "connectable" ? "filter-pill on" : "filter-pill"}
                aria-pressed={filter === "connectable"}
                onClick={() => {
                  setFilter("connectable");
                  setExpanded(false);
                }}
              >
                {t("disc.filter.connectable")} ({connectableCount})
              </button>
              <button type="button" className={filter === "unnamed" ? "filter-pill on" : "filter-pill"}
                aria-pressed={filter === "unnamed"} onClick={() => {
                  setFilter("unnamed");
                  setHideRandomized(false);
                  setExpanded(false);
                }}>
                {t("watch.unnamed")} ({unnamedCount})
              </button>
            </div>
            <div className="discovery-toolbar-tools">
              {randomizedCount > 0 && (
                <button
                  type="button"
                  className={hideRandomized ? "filter-pill on" : "filter-pill"}
                  aria-pressed={hideRandomized}
                  onClick={() => {
                    setHideRandomized((current) => !current);
                    setExpanded(false);
                  }}
                >
                  {t("disc.filter.hideRandomized")} ({randomizedCount})
                </button>
              )}
              <input
                className="input discovery-search"
                type="search"
                value={query}
                placeholder={t("disc.search")}
                aria-label={t("disc.search")}
                onChange={(event) => {
                  setQuery(event.target.value);
                  setExpanded(false);
                }}
              />
              {groups.length > 0 && (
                <select
                  className="select discovery-group-filter"
                  value={groupFilter}
                  aria-label={t("disc.group")}
                  onChange={(event) => {
                    setGroupFilter(event.target.value);
                    setExpanded(false);
                  }}
                >
                  <option value="">{t("disc.group.all")}</option>
                  {groups.map((group) => (
                    <option key={group} value={group}>
                      {group}
                    </option>
                  ))}
                </select>
              )}
            </div>
          </div>

          {filtered.length === 0 ? (
            <p className="empty">{t("disc.emptyFiltered")}</p>
          ) : (
            <>
              <div className="discovery-grid">
                {visible.map((lead) => {
                  const observedName = lead.hostname && isFallbackDeviceName(lead.deviceName)
                    ? lead.hostname
                    : (lead.deviceName ?? "").trim() || lead.hostname || lead.address;
                  const displayName = leadLabel(lead) || observedName;
                  const hostname = (lead.hostname ?? "").trim();
                  const services = leadServices(lead);
                  const sources = lead.sources !== undefined && lead.sources.length > 0 ? lead.sources : [lead.source];
                  const adb = isADBLead(lead);
                  const username = users[lead.id] ?? "";
                  const aliasDraft = aliases[lead.id] ?? ((lead.alias ?? "").trim() || observedName);
                  const adopted = lead.state === "adopted";
                  const randomized = isRandomizedLead(lead);
                  const effectiveKind = (lead.kindOverride ?? "").trim() || lead.deviceKind || "";
                  const effectiveOS = ((lead.osOverride ?? "").trim() || lead.osHint || "") as OSFamily | "";
                  const canGuide = !adb && (!effectiveOS || effectiveOS === "linux");
                  const hint = routerHint([aliasDraft, observedName, hostname, lead.vendor, effectiveKind, ...services]);
                  const routerPort = canGuide ? routerPorts[lead.id] : undefined;
                  const openWrt = routerPort !== undefined;
                  const portOK = !openWrt || (/^[0-9]+$/.test(routerPort) && +routerPort >= 1 && +routerPort <= 65535);
                  const evidence = lead.evidence ?? [];
                  const lastDiscovered = lead.lastDiscoveredAt ?? lead.discoveredAt;
                  return (
                    <article className="card discovery-card" key={lead.id}>
                      <div className="discovery-head">
                        <Hardware kind={effectiveKind} />
                        <div>
                          <p className="device-name">{displayName}</p>
                          {(lead.alias ?? "").trim() !== "" && observedName !== displayName && (
                            <p className="device-meta">{observedName}</p>
                          )}
                          {hostname !== "" && hostname !== displayName && hostname !== observedName && (
                            <p className="device-meta mono">{hostname}</p>
                          )}
                          <p className="device-meta mono">
                            {lead.address}
                            {lead.port > 0 ? `:${lead.port}` : ""}
                          </p>
                        </div>
                        <span className={lead.state === "adopted" ? "chip ok" : "chip"}>{t(stateKey(lead.state))}</span>
                      </div>

                      <div className="chip-row">
                        <span className="chip">{t(kindKey(effectiveKind))}</span>
                        {effectiveOS !== "" && <span className="chip os">{osFamilyLabel(t, effectiveOS)}</span>}
                        {(lead.group ?? "").trim() !== "" && (
                          <span className="chip brand">
                            {t("disc.group")}: {lead.group}
                          </span>
                        )}
                        {lead.vendor !== undefined && lead.vendor !== "" && <span className="chip">{lead.vendor}</span>}
                        {randomized ? (
                          <span className="chip warn" title={t("disc.randomMacHint")}>
                            {t("disc.randomMac")}
                          </span>
                        ) : (
                          lead.macPrefix !== undefined &&
                          lead.macPrefix !== "" && (
                            <span className="chip mono">
                              {t("disc.mac")} {lead.macPrefix}
                            </span>
                          )
                        )}
                        {services.map((service) => (
                          <span className="chip info" key={service}>
                            {service}
                          </span>
                        ))}
                      </div>

                      <details className="evidence">
                        <summary>{t("disc.evidence")}</summary>
                        <div className="discovery-meta">
                          <span className="hint">{t("disc.sources")}</span>
                          <div className="chip-row">
                            {sources.map((source) => (
                              <span className="chip" key={source}>
                                {sourceLabel(source, t)}
                              </span>
                            ))}
                          </div>
                        </div>

                        {evidence.length > 0 && (
                          <div className="discovery-meta">
                            <div className="chip-row">
                              {evidence.map((item) => (
                                <span className="chip mono" key={item}>
                                  {item}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}

                        {lastDiscovered !== "" && (
                          <p className="hint">
                            {t("disc.lastDiscovered")}: {formatStamp(lastDiscovered, lang)}
                          </p>
                        )}

                        {lead.note !== undefined && lead.note !== "" && <p className="hint">{lead.note}</p>}
                      </details>
                      {editingId === lead.id && (
                        <div className="correction-panel">
                          <div className="form-grid">
                            <label className="field">
                              <span>{t("disc.alias")}</span>
                              <input
                                className="input"
                                value={editAlias}
                                placeholder={t("disc.alias")}
                                onChange={(event) => setEditAlias(event.target.value)}
                              />
                            </label>
                            <label className="field">
                              <span>{t("disc.group")}</span>
                              <input
                                className="input"
                                value={editGroup}
                                placeholder={t("disc.group")}
                                onChange={(event) => setEditGroup(event.target.value)}
                              />
                            </label>
                            <label className="field">
                              <span>{t("disc.kind")}</span>
                              <select
                                className="select"
                                value={editKind}
                                onChange={(event) => setEditKind(event.target.value)}
                              >
                                <option value="">{t("disc.kind.unknown")}</option>
                                <option value="computer">{t("disc.kind.computer")}</option>
                                <option value="server">{t("disc.kind.server")}</option>
                                <option value="phone">{t("disc.kind.phone")}</option>
                                <option value="tv">{t("disc.kind.tv")}</option>
                                <option value="network">{t("disc.kind.network")}</option>
                              </select>
                            </label>
                            <label className="field">
                              <span>{t("reg.os")}</span>
                              <select
                                className="select"
                                value={editOS}
                                onChange={(event) => setEditOS(event.target.value)}
                              >
                                <option value="">{t("common.unknown")}</option>
                                <option value="linux">{t("reg.os.linux")}</option>
                                <option value="macos">{t("reg.os.macos")}</option>
                                <option value="windows">{t("reg.os.windows")}</option>
                                <option value="android">{t("reg.os.android")}</option>
                              </select>
                            </label>
                          </div>
                          <div className="btn-row">
                            <button
                              type="button"
                              className="btn btn-sm btn-primary"
                              disabled={busy || scanning}
                              onClick={() =>
                                void guard(async () => {
                                  await onCorrect(lead.id, {
                                    alias: editAlias.trim(),
                                    group: editGroup.trim(),
                                    kind: editKind,
                                    osFamily: editOS,
                                  });
                                  setEditingId("");
                                })
                              }
                            >
                              {t("disc.correct.save")}
                            </button>
                            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setEditingId("")}>
                              {t("common.cancel")}
                            </button>
                          </div>
                        </div>
                      )}

                      {!adopted && (
                        <div className="discovery-actions">
                          {canGuide && (
                            <RouterGuide compact hint={hint} active={openWrt} disabled={busy || scanning}
                              onChange={(selected) => setRouterPorts((prev) => ({
                                ...prev, [lead.id]: selected ? suggestedSSHPort(lead) : undefined,
                              }))} />
                          )}
                          {openWrt && (
                            <label className="field router-port">
                              <span>SSH · {t("reg.port")}</span>
                              <input className="input" inputMode="numeric" value={routerPort}
                                aria-invalid={!portOK}
                                onChange={(event) => {
                                  const value = event.target.value;
                                  setRouterPorts((prev) => ({ ...prev, [lead.id]: value }));
                                }} />
                            </label>
                          )}
                          <input
                            className="input discovery-alias"
                            value={aliasDraft}
                            placeholder={t("disc.alias")}
                            aria-label={t("disc.alias")}
                            onChange={(event) =>
                              setAliases((current) => ({ ...current, [lead.id]: event.target.value }))
                            }
                          />
                          {!adb && (
                            <input
                              className="input discovery-user"
                              readOnly={openWrt}
                              value={openWrt ? "root" : username}
                              placeholder={t("disc.user")}
                              aria-label={t("disc.user")}
                              onChange={(event) =>
                                setUsers((current) => ({ ...current, [lead.id]: event.target.value }))
                              }
                            />
                          )}
                          <button
                            type="button"
                            className="btn btn-sm btn-primary"
                            disabled={busy || scanning || !portOK || (!adb && !openWrt && username.trim() === "")}
                            onClick={() =>
                              void guard(() => onAdopt(lead.id, adb ? "" : openWrt ? "root" : username.trim(),
                                aliasDraft.trim(), openWrt ? "openwrt" : undefined, openWrt ? Number(routerPort) : undefined))
                            }
                          >
                            {t("disc.adopt")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy || scanning}
                            onClick={() => openEditor(lead)}
                          >
                            {t(needsName(lead) ? "watch.name" : "disc.correct")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy || scanning}
                            onClick={() => void guard(() => onIgnore(lead.id))}
                          >
                            {t("disc.ignore")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy || scanning}
                            onClick={() => void guard(() => onUnsupported(lead.id, t("disc.unsupportedReasonDefault")))}
                          >
                            {t("disc.unsupported")}
                          </button>
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>
              {filtered.length > PAGE_SIZE && (
                <div className="discovery-pager">
                  {expanded ? (
                    <button type="button" className="btn btn-sm" onClick={() => setExpanded(false)}>
                      {t("disc.showLess")}
                    </button>
                  ) : (
                    <button type="button" className="btn btn-sm" onClick={() => setExpanded(true)}>
                      {t("disc.showAll", { count: filtered.length })}
                    </button>
                  )}
                </div>
              )}
            </>
          )}
        </>
      )}
    </article>
  );
}
