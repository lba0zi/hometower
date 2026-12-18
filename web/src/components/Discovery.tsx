import { useMemo, useState } from "react";
import type { DiscoveryLead } from "../types";
import { osFamilyLabel, useLang, useT } from "../i18n";
import type { MessageKey } from "../i18n";
import { formatStamp } from "../format";
import { RadarIcon } from "./Icons";

interface DiscoveryProps {
  leads: DiscoveryLead[];
  discoveryEnabled: boolean;
  busy: boolean;
  onToggle: (enabled: boolean) => Promise<void>;
  onScan: () => Promise<void>;
  onIgnore: (id: string) => Promise<void>;
  onUnsupported: (id: string, reason: string) => Promise<void>;
  onAdopt: (id: string, username: string, alias: string) => Promise<void>;
}

type LeadFilter = "all" | "identified" | "connectable";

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
  return (
    trimmed.startsWith("局域网设备 (") ||
    trimmed.endsWith(" 设备") ||
    trimmed.includes(" 设备 (")
  );
}

function hasRealName(lead: DiscoveryLead): boolean {
  if ((lead.hostname ?? "").trim() !== "") {
    return true;
  }
  return (lead.deviceName ?? "").trim() !== "" && !isFallbackDeviceName(lead.deviceName);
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
  return leadServices(lead).some(
    (service) => /\b(ssh|adb)\b/i.test(service) || service.toUpperCase().includes("ADB"),
  );
}

function isIdentifiedLead(lead: DiscoveryLead): boolean {
  return (
    isConnectableLead(lead) ||
    hasRealName(lead) ||
    (lead.vendor ?? "").trim() !== ""
  );
}

function isRandomizedLead(lead: DiscoveryLead): boolean {
  return lead.randomizedMac === true;
}

function leadTier(lead: DiscoveryLead): number {
  if ((lead.protocolHint ?? "") !== "") {
    return 0;
  }
  if (hasRealName(lead)) {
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
    lead.deviceName ?? "",
    lead.hostname ?? "",
    lead.vendor ?? "",
    lead.address ?? "",
    lead.macPrefix ?? "",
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
  leads,
  discoveryEnabled,
  busy,
  onToggle,
  onScan,
  onIgnore,
  onUnsupported,
  onAdopt,
}: DiscoveryProps) {
  const t = useT();
  const lang = useLang();
  const [users, setUsers] = useState<Record<string, string>>({});
  const [aliases, setAliases] = useState<Record<string, string>>({});
  const [scanning, setScanning] = useState<boolean>(false);
  const [filter, setFilter] = useState<LeadFilter>("all");
  const [hideRandomized, setHideRandomized] = useState<boolean>(false);
  const [query, setQuery] = useState<string>("");
  const [expanded, setExpanded] = useState<boolean>(false);

  const sorted = useMemo(
    () => [...leads].sort(compareDiscoveryLeads),
    [leads],
  );
  const identifiedCount = useMemo(
    () => sorted.filter(isIdentifiedLead).length,
    [sorted],
  );
  const connectableCount = useMemo(
    () => sorted.filter(isConnectableLead).length,
    [sorted],
  );
  const randomizedCount = useMemo(
    () => sorted.filter(isRandomizedLead).length,
    [sorted],
  );
  const normalizedQuery = query.trim().toLowerCase();
  const filtered = useMemo(
    () =>
      sorted.filter((lead) => {
        if (filter === "identified" && !isIdentifiedLead(lead)) {
          return false;
        }
        if (filter === "connectable" && !isConnectableLead(lead)) {
          return false;
        }
        if (hideRandomized && isRandomizedLead(lead)) {
          return false;
        }
        return matchesSearch(lead, normalizedQuery);
      }),
    [sorted, filter, hideRandomized, normalizedQuery],
  );
  const visible = expanded ? filtered : filtered.slice(0, PAGE_SIZE);

  const guard = async (run: () => Promise<void>) => {
    try {
      await run();
    } catch {
      /* the console already reported the refusal */
    }
  };

  const scanNow = async () => {
    setScanning(true);
    try {
      await onScan();
    } catch {
      /* the console already reported the refusal */
    } finally {
      setScanning(false);
    }
  };

  const lastScan = leads.reduce((latest, lead) => {
    if (latest === "") {
      return lead.discoveredAt;
    }
    return new Date(lead.discoveredAt).getTime() > new Date(latest).getTime() ? lead.discoveredAt : latest;
  }, "");

  const statusText = scanning
    ? t("disc.status.scanning")
    : discoveryEnabled
      ? t("disc.status.active")
      : t("disc.status.paused");
  const statusTone = scanning ? "chip warn" : discoveryEnabled ? "chip ok" : "chip";

  return (
    <article className="card">
      <div className="card-head">
        <div>
          <p className="eyebrow">
            <RadarIcon width={12} height={12} /> {t("disc.title")}
          </p>
          <h3 className="card-title">{t("disc.title")}</h3>
          <p className="card-sub">{t("disc.sub")}</p>
        </div>
        <div className="card-tools">
          <span className={statusTone}>{statusText}</span>
          <span className="chip brand">{t("disc.count", { count: leads.length })}</span>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || scanning}
            onClick={() => void guard(() => onToggle(!discoveryEnabled))}
          >
            {discoveryEnabled ? t("disc.on") : t("disc.off")}
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={busy || scanning || !discoveryEnabled}
            onClick={() => void scanNow()}
          >
            {t("disc.scan")}
          </button>
        </div>
      </div>

      {lastScan !== "" && (
        <p className="hint">{t("disc.lastScan", { time: formatStamp(lastScan, lang) })}</p>
      )}

      {leads.length === 0 ? (
        <p className="empty">{discoveryEnabled ? t("disc.empty") : t("disc.emptyPaused")}</p>
      ) : (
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
            </div>
          </div>

          {filtered.length === 0 ? (
            <p className="empty">{t("disc.emptyFiltered")}</p>
          ) : (
            <>
              <div className="discovery-grid">
                {visible.map((lead) => {
                  const displayName = (lead.deviceName ?? "").trim() || lead.hostname || lead.address;
                  const hostname = (lead.hostname ?? "").trim();
                  const services = leadServices(lead);
                  const sources =
                    lead.sources !== undefined && lead.sources.length > 0 ? lead.sources : [lead.source];
                  const adb = isADBLead(lead);
                  const username = users[lead.id] ?? "";
                  const aliasDraft = aliases[lead.id] ?? displayName;
                  const adopted = lead.state === "adopted";
                  const randomized = isRandomizedLead(lead);
                  return (
                    <article className="card discovery-card" key={lead.id}>
                      <div className="discovery-head">
                        <div>
                          <p className="device-name">{displayName}</p>
                          {hostname !== "" && hostname !== displayName && (
                            <p className="device-meta mono">{hostname}</p>
                          )}
                          <p className="device-meta mono">
                            {lead.address}
                            {lead.port > 0 ? `:${lead.port}` : ""}
                          </p>
                        </div>
                        <span className={lead.state === "adopted" ? "chip ok" : "chip"}>
                          {t(stateKey(lead.state))}
                        </span>
                      </div>

                      <div className="chip-row">
                        <span className="chip">{t(kindKey(lead.deviceKind))}</span>
                        {lead.osHint !== undefined && lead.osHint !== "" && (
                          <span className="chip os">{osFamilyLabel(t, lead.osHint)}</span>
                        )}
                        {lead.vendor !== undefined && lead.vendor !== "" && (
                          <span className="chip">{lead.vendor}</span>
                        )}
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

                      {lead.note !== undefined && lead.note !== "" && <p className="hint">{lead.note}</p>}

                      {!adopted && (
                        <div className="discovery-actions">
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
                              value={username}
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
                            disabled={busy || scanning || (!adb && username.trim() === "")}
                            onClick={() =>
                              void guard(() =>
                                onAdopt(lead.id, adb ? "" : username.trim(), aliasDraft.trim()),
                              )
                            }
                          >
                            {t("disc.adopt")}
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
                            onClick={() =>
                              void guard(() => onUnsupported(lead.id, t("disc.unsupportedReasonDefault")))
                            }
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
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setExpanded(false)}
                    >
                      {t("disc.showLess")}
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setExpanded(true)}
                    >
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
