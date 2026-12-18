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
import ApprovalCards from "./components/ApprovalCards";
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
  lang: Lang;
  onLang: (lang: Lang) => void;
  theme: Theme;
  onTheme: (theme: Theme) => void;
}

export default function DemoConsole({ lang, onLang, theme, onTheme }: DemoConsoleProps) {
  const t = useT();
  const [status, setStatus] = useState<Status | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [actionError, setActionError] = useState<string>("");
  const [syncError, setSyncError] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);
  const [syncing, setSyncing] = useState<boolean>(false);
  const [lastSync, setLastSync] = useState<string>("");

  const [client, setClient] = useState<string>("client-a");
  const [deviceId, setDeviceId] = useState<string>("");
  const [service, setService] = useState<string>("demo-agent");

  const refreshSeq = useRef(0);

  const refresh = useCallback(async () => {
    const seq = ++refreshSeq.current;
    setSyncing(true);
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
        return;
      }
      setStatus(nextStatus);
      setDevices(nextDevices);
      setApprovals(nextApprovals);
      setEvents(nextEvents);
      setSyncError("");
      setLastSync(formatClock(new Date().toISOString(), lang));
    } catch (cause) {
      if (seq !== refreshSeq.current) {
        return;
      }
      setSyncError(cause instanceof Error ? cause.message : "the console API is unreachable");
    } finally {
      if (seq === refreshSeq.current) {
        setSyncing(false);
      }
    }
  }, [lang]);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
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

  const pending = useMemo(
    () => approvals.filter((approval) => approval.decision === "pending"),
    [approvals],
  );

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

  return (
    <div className="shell">
      <TopBar
        mode="demo"
        lang={lang}
        onLang={onLang}
        theme={theme}
        onTheme={onTheme}
        syncing={syncing}
        lastSync={lastSync}
        onRefresh={() => void refresh()}
      />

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

      <section className="bento">
        <article className="card hero span-8">
          <div className="card-head">
            <div>
              <p className="eyebrow">{t("topo.title")}</p>
              <h2 className="card-title">{t("topo.title")}</h2>
              <p className="card-sub">{t("topo.sub")}</p>
            </div>
            <div className="card-tools">
              <span className="chip brand">
                {t("stat.policy.devices")} {status?.deviceCount ?? devices.length}
              </span>
              <span className={pending.length > 0 ? "chip warn" : "chip"}>
                {t("stat.policy.pending")} {status?.pendingApprovals ?? pending.length}
              </span>
            </div>
          </div>
          <Topology
            clients={topoClients}
            devices={topoDevices}
            emergencyStop={stop}
            keyringBlocked={keyringBlocked}
            auditBroken={false}
            policyVersion={status?.policyVersion ?? ""}
            pendingApprovals={status?.pendingApprovals ?? pending.length}
          />
        </article>

        <EmergencyCard
          engaged={stop}
          busy={busy || status === null}
          onEngage={() => void run(() => setEmergencyStop(true))}
          onRelease={() => void run(() => setEmergencyStop(false))}
          receipts={[]}
          onDismissReceipts={() => undefined}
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
          pendingApprovals={status?.pendingApprovals ?? pending.length}
        />
      </section>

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

      <section className="section">
        <div className="section-head">
          <div>
            <h2 className="section-title">{t("dev.title")}</h2>
            <p className="section-sub">{t("dev.sub")}</p>
          </div>
          <div className="section-tools">
            <span className="chip">{devices.length}</span>
          </div>
        </div>
        <DeviceRadar
          devices={devices}
          busy={busy}
          onRevoke={(grantClient, grantDevice) => void run(() => revokeGrant(grantClient, grantDevice))}
        />
      </section>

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

      <footer className="footer">
        <p>{t("footer.demo")}</p>
        <p>{t("footer.csp")}</p>
      </footer>
    </div>
  );
}
