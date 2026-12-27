import { isConnected } from "./components/DeviceStatus";
import { Fleet } from "./components/Fleet";
import { Navigation, Overview, type Tab } from "./components/Workspace";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  createApproval,
  decideApproval,
  fetchApprovals,
  fetchAudit,
  fetchDevices,
  fetchStatus,
  loadSession,
  revokeGrant,
  setEmergencyStop,
} from "./api";
import ApprovalCards, { needsDecision } from "./components/ApprovalCards";
import AuditTimeline from "./components/AuditTimeline";
import DeviceRadar from "./components/DeviceRadar";
import { AuditCard, EmergencyCard, KeyringCard, ModeCard, PolicyCard } from "./components/HeroCards";
import TopBar from "./components/TopBar";
import type { Theme } from "./components/TopBar";
import Topology from "./components/Topology";
import type { TopoClient, TopoDevice } from "./components/Topology";
import { formatClock } from "./format";
import { useT } from "./i18n";
import type { Lang } from "./i18n";
import type { Approval, AuditEvent, Device, Status } from "./types";

const REFRESH_MS = 5000;

interface DemoConsoleProps {
  motion: boolean;
  onMotion: () => void;
  lang: Lang;
  onLang: (lang: Lang) => void;
  theme: Theme;
  onTheme: (theme: Theme) => void;
}

export default function DemoConsole({ lang, onLang, theme, onTheme, motion, onMotion }: DemoConsoleProps) {
  const t = useT();
  const [status, setStatus] = useState<Status | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [actionError, setActionError] = useState<string>("");
  const [syncError, setSyncError] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);
  const [stopError, setStopError] = useState("");
  const [stopping, setStopping] = useState(false);
  const [lastSync, setLastSync] = useState<string>("");

  const [pins, setPins] = useState<string[]>([]);
  const [chart, setChart] = useState(true);
  const [selected, setSelected] = useState("");
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState<Tab>("devices");
  const [client, setClient] = useState<string>("client-a");
  const [deviceId, setDeviceId] = useState<string>("");
  const [service, setService] = useState<string>("demo-agent");

  const refreshSeq = useRef(0);

  const refresh = useCallback(async () => {
    const seq = ++refreshSeq.current;
    try {
      // Always refresh the session so a restarted server hands out its new
      // CSRF token before the next poll or operator action.
      await loadSession();
      const [nextStatus, nextDevices, nextApprovals, nextEvents] = await Promise.all([
        fetchStatus(),
        fetchDevices(),
        fetchApprovals(),
        fetchAudit(),
      ]);
      if (seq !== refreshSeq.current) {
        return false;
      }
      setStatus(nextStatus);
      setDevices(nextDevices);
      setApprovals(nextApprovals);
      setEvents(nextEvents);
      setSyncError("");
      setLastSync(formatClock(new Date().toISOString(), lang));
      return true;
    } catch (cause) {
      if (seq !== refreshSeq.current) {
        return false;
      }
      setSyncError(cause instanceof Error ? cause.message : "the console API is unreachable");
      return false;
    }
  }, [lang]);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      if (!document.hidden) void refresh();
    }, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    if (deviceId === "" && devices.length > 0) {
      setDeviceId(devices[0]?.id ?? "");
    }
  }, [devices, deviceId]);

  const run = useCallback(
    async (action: () => Promise<unknown>) => {
      setBusy(true);
      try {
        await action();
        setActionError("");
        await refresh();
      } catch (cause) {
        setActionError(cause instanceof Error ? cause.message : "the request failed");
      } finally {
        setBusy(false);
      }
    },
    [refresh],
  );

  const pending = useMemo(() => approvals.filter(needsDecision), [approvals]);

  const topoClients = useMemo<TopoClient[]>(() => {
    const map = new Map<string, boolean>();
    for (const device of devices) {
      for (const grant of device.grants ?? []) {
        const known = map.get(grant.client);
        map.set(grant.client, known === undefined ? grant.revoked : known && grant.revoked);
      }
    }
    for (const approval of approvals) {
      if (!map.has(approval.client)) {
        map.set(approval.client, false);
      }
    }
    return Array.from(map, ([code, revoked]) => ({ code, revoked }));
  }, [devices, approvals]);

  const topoDevices = useMemo<TopoDevice[]>(
    () =>
      devices.map((device) => ({
        code: device.code,
        reachability: device.reachability,
        adoption: device.adoption,
      })),
    [devices],
  );

  const keyringBlocked = status !== null && (!status.keyring.available || status.keyring.locked === true);
  const stop = status?.emergencyStop === true;

  const navigate = (next: Tab) => {
    setTab(next);
    window.scrollTo(0, 0);
    requestAnimationFrame(() => document.querySelector<HTMLElement>(".tab.on")?.focus({ preventScroll: true }));
  };
  const navigation = { tab, navigate, local: false, pending: pending.length };
  useEffect(() => {
    if (actionError || stopError)
      document.querySelector(".shell > .notice[role=alert]")?.scrollIntoView({ block: "nearest" });
  }, [actionError, stopError]);

  const engage = async () => {
    if (stopping || stop) return;
    setStopping(true);
    try {
      const engaged = await setEmergencyStop(true);
      setStatus((current) => current && { ...current, emergencyStop: engaged });
      setStopError("");
      await refresh();
    } catch (cause) {
      setStopError(cause instanceof Error ? cause.message : t("app.bootError"));
      // The backend can engage the stop even when cancellation cleanup fails.
      await refresh();
    } finally {
      setStopping(false);
    }
  };

  return (
    <div className="shell">
      <div className="station-nav">
        <TopBar
          mode="demo"
          lang={lang}
          onLang={onLang}
          theme={theme}
          onTheme={onTheme}
          motion={motion}
          onMotion={onMotion}
          stop={stop}
          stopping={stopping}
          onStop={engage}
          safety={() => navigate("safety")}
          error={syncError}
          lastSync={lastSync}
          onRefresh={() => refresh()}
        />
        <Navigation {...navigation} />
      </div>
      {stopError && (
        <div className="notice stop" role="alert">
          {stopError}
        </div>
      )}
      {stop && tab !== "safety" && (
        <div className="notice stop" role="alert">
          {t("stop.desc.engaged")}
          <button className="btn btn-sm" onClick={() => navigate("safety")}>
            {t("ui.safety")} →
          </button>
        </div>
      )}

      {(syncError || actionError.includes("reload the page") || stopError.includes("reload the page")) && (
        <button className="btn btn-sm" onClick={() => window.location.reload()}>
          {t("ui.retry")} ↻
        </button>
      )}
      {actionError !== "" && (
        <div className="notice stop" role="alert">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">{actionError}</span>
          </div>
          <button type="button" className="btn btn-sm" onClick={() => setActionError("")}>
            {t("common.close")}
          </button>
        </div>
      )}

      {syncError !== "" && (
        <div className="notice warn" role="status">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">{syncError}</span>
          </div>
        </div>
      )}

      {status === null ? (
        !syncError && (
          <p className="empty" role="status">
            {t("common.loading")}
          </p>
        )
      ) : (
        <>
          {tab === "safety" && (
            <section className="bento security">
              <EmergencyCard
                engaged={stop}
                busy={stopping || (stop && busy) || status === null}
                onEngage={() => void engage()}
                onRelease={() =>
                  void run(async () => {
                    const engaged = await setEmergencyStop(false);
                    setStatus((current) => current && { ...current, emergencyStop: engaged });
                    setStopError("");
                  })
                }
              />

              <ModeCard
                mode="demo"
                networkProbing={status?.networkProbing === true}
                sshKeysRead={status?.sshKeysRead === true}
                externalModelCall={status?.externalModelCall === true}
              />
              <KeyringCard keyring={status?.keyring} />
              <AuditCard auditWritable={undefined} />
              <PolicyCard
                policyVersion={status?.policyVersion ?? ""}
                deviceCount={status?.deviceCount ?? devices.length}
                pendingApprovals={pending.length}
              />
            </section>
          )}
          {tab === "devices" && (
            <div className="stack workspace">
              {(!chart || !devices.length) && (
                <Overview
                  showBeacon={() => {
                    setQuery("");
                    setChart(true);
                    window.scrollTo(0, 0);
                  }}
                  {...navigation}
                  total={devices.length}
                  online={devices.filter(isConnected).length}
                >
                  <Topology
                    clients={topoClients}
                    devices={topoDevices}
                    emergencyStop={stop}
                    keyringBlocked={keyringBlocked}
                    auditBroken={false}
                    policyVersion={status?.policyVersion ?? ""}
                    pendingApprovals={pending.length}
                  />
                </Overview>
              )}
              <Fleet
                beacon={
                  chart
                    ? {
                        day: theme === "light",
                        motion,
                        stopped: stop || stopping,
                        list: () => {
                          setChart(false);
                          window.scrollTo(0, 0);
                        },
                      }
                    : undefined
                }
                pins={pins}
                pin={setPins}
                query={query}
                search={setQuery}
                selected={selected}
                choose={setSelected}
                busy={busy}
                devices={devices.filter((d) =>
                  [d.code, d.hostname, d.platform, d.address].some((v) =>
                    v?.toLowerCase().includes(query.trim().toLowerCase()),
                  ),
                )}
                empty={devices.length ? t("common.empty") : t("dev.empty")}
                kind={(d) => d.platform}
                render={(device) => (
                  <DeviceRadar
                    devices={[device]}
                    busy={busy}
                    onRevoke={(grantClient, grantDevice) => void run(() => revokeGrant(grantClient, grantDevice))}
                  />
                )}
              />
            </div>
          )}
          {tab === "approvals" && (
            <section className="section">
              <div className="section-head">
                <div>
                  <h2 className="section-title">{t("appr.title")}</h2>
                  <p className="section-sub">{t("appr.sub")}</p>
                </div>
                <div className="section-tools">
                  <span className={pending.length > 0 ? "chip warn" : "chip ok"}>
                    {t("stat.policy.pending")} {pending.length}
                  </span>
                </div>
              </div>
              <ApprovalCards
                approvals={approvals}
                busy={busy}
                onDecide={(requestId, approve) => void run(() => decideApproval(requestId, approve))}
              />

              <article className="card">
                <div className="card-head">
                  <div>
                    <p className="eyebrow">{t("appr.create.title")}</p>
                    <h3 className="card-title">{t("appr.create.title")}</h3>
                    <p className="card-sub">{t("appr.create.sub")}</p>
                  </div>
                </div>
                <div className="form-grid">
                  <label className="field">
                    <span>{t("appr.create.client")}</span>
                    <select className="select" value={client} onChange={(event) => setClient(event.target.value)}>
                      <option value="client-a">client-a</option>
                      <option value="client-b">client-b</option>
                    </select>
                  </label>
                  <label className="field">
                    <span>{t("appr.create.device")}</span>
                    <select className="select" value={deviceId} onChange={(event) => setDeviceId(event.target.value)}>
                      {devices.map((device) => (
                        <option key={device.id} value={device.id}>
                          {device.code}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="field">
                    <span>{t("appr.create.service")}</span>
                    <input className="input" value={service} onChange={(event) => setService(event.target.value)} />
                  </label>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy || deviceId === "" || service.trim() === ""}
                    onClick={() => void run(() => createApproval(client, deviceId, service.trim()))}
                  >
                    {t("appr.create.submit")}
                  </button>
                </div>
              </article>
            </section>
          )}
          {tab === "audit" && (
            <section className="section">
              <div className="section-head">
                <div>
                  <h2 className="section-title">{t("audit.title")}</h2>
                  <p className="section-sub">{t("audit.sub")}</p>
                </div>
              </div>
              <article className="card">
                <AuditTimeline events={events} />
              </article>
            </section>
          )}
        </>
      )}
      <footer className="footer">
        <p>{t("footer.demo")}</p>
        <p>{t("footer.csp")}</p>
      </footer>
    </div>
  );
}
