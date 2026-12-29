import {AlertStrip} from "./components/Watch";
import { deviceChanges, visibleNotices, type Bulletin, type Notice } from "./components/DiscoveryWatch";
import { Orbit, Projection } from "./beacon/Orbit";
import { managementError } from "./components/MCPSetup";
import { isConnected } from "./components/DeviceStatus";
import { RouterGuide, routerHint } from "./components/RouterGuide";
import { Fleet } from "./components/Fleet";
import { useDeviceView } from "./components/useDeviceView";
import { Navigation, Overview, Surface, type Tab } from "./components/Workspace";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  loadSession,
  addLocalDevice,
  moveDeviceGroup,
  adoptLead,
  approveLocalProposal,
  confirmLocalCleanup,
  confirmLocalHostKey,
  correctLocalLead,
  createLocalClient,
  decideLocalApproval,
  deleteLocalFile,
  fetchClientInstructions,
  fetchClientPreview,
  fetchLocalApprovals,
  fetchLocalAudit,
  fetchLocalClients,
  fetchLocalDeviceDetail,
  fetchLocalDevicePolicies,
  fetchLocalDevices,
  fetchLocalFiles,
  fetchLocalGrants,
  fetchLocalLeads,
  fetchLocalProposals,
  fetchLocalStatus,
  correctPlatform,
  fetchWizard,
  ignoreLead,
  restoreLead,
  forgetRootPassword,
  installLocalKey,
  localFileDownloadURL,
  markLeadUnsupported,
  markLocalUnsupported,
  pauseLocalClient,
  pauseLocalDevice,
  probeLocalDevice,
  readLocalFile,
  reconnectLocalDevice,
  registerLocalFile,
  rejectLocalProposal,
  removeLocalDevice,
  resumeLocalClient,
  resumeLocalDevice,
  retryLocalCleanup,
  revokeLocalClient,
  revokeLocalDevice,
  revokeLocalGrant,
  runClientSelfCheck,
  scanLocalLeads,
  setLocalDevicePolicy,
  setLocalDiscovery,
  selectDiscoveryNetwork,
  setLocalEmergencyStop,
  setLocalGrant,
  updateLocalAddress,
  updateLocalClientCapabilities,
  updateLocalDeviceMetadata,
  verifyLocalDevice,
} from "./api";
import ApprovalCards, { needsDecision } from "./components/ApprovalCards";
import Settings, {GlobalTools} from "./components/Settings";
import Tasks from "./components/Tasks";
import AuditTimeline from "./components/AuditTimeline";
import DeviceDetail from "./components/DeviceDetail";
import { sshActionError } from "./components/RouterGuide";
import { CandidateReview } from "./components/CandidateReview";
import { Intake } from "./components/Intake";
import Discovery from "./components/Discovery";
import { AuditCard, Receipts, EmergencyCard, KeyringCard, ModeCard, PolicyCard } from "./components/HeroCards";
import LocalDeviceCard from "./components/LocalDeviceCard";
import { useCardInspections } from "./components/QuickInspection";
import type { DeviceActions } from "./components/LocalDeviceCard";
import FileProposals from "./components/FileProposals";
import { fileProposals, type FileProposal } from "./api";
import OperationReviews from "./components/OperationReviews";
import {operationReviews, type OperationReview} from "./api";
import PendingProposals from "./components/PendingProposals";
import TakeoverWizard from "./components/TakeoverWizard";
import TopBar from "./components/TopBar";
import type { Theme } from "./components/TopBar";
import Topology from "./components/Topology";
import Vault from "./components/Vault";
import { formatClock } from "./format";
import { translate, useT } from "./i18n";
import type { Lang } from "./i18n";
import type {
  Action,
  ActionResult,
  AgentClient,
  AgentGrant,
  Approval,
  AuditEvent,
  DeviceDetail as DeviceDetailData,
  DevicePolicy,
  DeviceProtocol,
  DiscoveryLead,
  HostKeyDiff,
  LocalStatus,
  OnboardDevice,
  OnboardingProposal,
  OSFamily,
  ProbeResult,
  RegisteredFile,
  RevokeResult,
  KeyInstallOptions,
  VerifyResult,
  Wizard,
} from "./types";

const REFRESH_MS = 8000;

interface LocalConsoleProps {
  motion: boolean;
  onMotion: () => void;
  lang: Lang;
  onLang: (lang: Lang) => void;
  theme: Theme;
  onTheme: (theme: Theme) => void;
}

export default function LocalConsole({ lang, onLang, theme, onTheme, motion, onMotion }: LocalConsoleProps) {
  const t = useT();
  const trigger = useRef<HTMLElement | null>(null);
  const [status, setStatus] = useState<LocalStatus | null>(null);
  const [devices, setDevices] = useState<OnboardDevice[]>([]);
  const lastDevices = useRef<OnboardDevice[]>([]);
  const [bulletin, setBulletin] = useState<Bulletin>({ changes: [] });
  const [connections, setConnections] = useState<Notice[]>([]);
  const [read, setRead] = useState<Set<string>>(new Set());
  const [leads, setLeads] = useState<DiscoveryLead[]>([]);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [clients, setClients] = useState<AgentClient[]>([]);
  const [grants, setGrants] = useState<AgentGrant[]>([]);
  const [policies, setPolicies] = useState<DevicePolicy[]>([]);
  const [opReviews,setOpReviews]=useState<OperationReview[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [fileRequests, setFileRequests] = useState<FileProposal[]>([]);
  const [proposals, setProposals] = useState<OnboardingProposal[]>([]);
  const [files, setFiles] = useState<RegisteredFile[]>([]);
  const [wizard, updateWizard] = useState<Wizard | null>(null);
  const wizardRequest = useRef(0);
  const wizardIdRef = useRef("");
  const setWizard = useCallback((guide: Wizard | null) => {
    if (!guide) wizardRequest.current++;
    wizardIdRef.current = guide?.deviceId ?? "";
    updateWizard(guide);
  }, []);
  const [detail, setDetail] = useState<DeviceDetailData | null>(null);
  const detailIdRef = useRef<string>("");
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const [mismatch, setMismatch] = useState<HostKeyDiff | null>(null);
  const [verifyNote, setVerifyNote] = useState<{ deviceId: string; online: boolean; message?: string } | null>(null);
  const [revokeReceipt, setRevokeReceipt] = useState<{ alias: string; result: RevokeResult } | null>(null);
  const [receipts, setReceipts] = useState<ActionResult[]>([]);
  const [created, setCreated] = useState<{ code: string; token: string } | null>(null);
  const [actionError, setActionError] = useState<string>("");
  const [syncError, setSyncError] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);
  const [stopError, setStopError] = useState("");
  const [stopping, setStopping] = useState(false);
  const [lastSync, setLastSync] = useState<string>("");
  const view = useDeviceView("ht.localPins");
  const [working, setWorking] = useState("");
  const [credentialView,setCredentialView] = useState(false);
  const [tab, setTab] = useState<Tab>("devices");
  const [grantTarget, setGrantTarget] = useState<{ deviceId: string; clientId: string }>();

  const [scanDone, setScanDone] = useState(0);
  const [scanning, setScanning] = useState(false);
  const [scanFailed, setScanFailed] = useState(false);
  const scan = async () => {
    setScanning(true);
    setScanFailed(false);
    try {
      setLeads(await scanLocalLeads());
      setScanDone((count) => count + 1);
    } catch (error) {
      setScanFailed(true);
      throw error;
    } finally {
      setScanning(false);
    }
  };
  const [alias, setAlias] = useState<string>("");
  const [group, setGroup] = useState<string>("");
  const [address, setAddress] = useState<string>("");
  const [port, setPort] = useState<string>("22");
  const [username, setUsername] = useState<string>("");
  const [osFamily, setOsFamily] = useState<OSFamily>("linux");
  const [protocol, setProtocol] = useState<DeviceProtocol>("ssh");
  const [openWrt, setOpenWrt] = useState(false);
  const account = openWrt ? "root" : username.trim();
  const isAndroid = osFamily === "android";
  const numericPort = Number(port);
  const portValid = Number.isInteger(numericPort) && numericPort >= 1 && numericPort <= 65535;
  const registerDisabled =
    busy ||
    alias.trim() === "" ||
    address.trim() === "" ||
    (isAndroid
      ? protocol === "adb-tls"
        ? !portValid
        : port.trim() !== "" && !portValid
      : account === "" || (port.trim() !== "" && !portValid));

  const selectOS = (value: OSFamily) => {
    setOsFamily(value);
    setOpenWrt(false);
    if (value === "android") {
      setProtocol("adb-tls");
      if (port === "22" || port === "") {
        setPort("");
      }
    } else {
      setProtocol("ssh");
      if (port === "5555" || port === "") {
        setPort("22");
      }
    }
  };

  const selectProtocol = (value: DeviceProtocol) => {
    setProtocol(value);
    if (value === "adb-tcp") {
      if (port === "" || port === "22") {
        setPort("5555");
      }
    } else if (port === "5555" || port === "22") {
      setPort("");
    }
  };

  const refreshSeq = useRef(0);

  const refresh = useCallback(
    async (manual = false) => {
      const seq = ++refreshSeq.current;
      try {
        if (manual) await loadSession();
        const [
          nextStatus,
          nextDevices,
          nextLeads,
          nextEvents,
          nextClients,
          nextGrants,
          nextPolicies,
          nextOpReviews,
          nextApprovals,
          nextProposals,
          nextFileRequests,
          nextFiles,
        ] = await Promise.all([
          fetchLocalStatus(),
          fetchLocalDevices(),
          fetchLocalLeads(),
          fetchLocalAudit(),
          fetchLocalClients(),
          fetchLocalGrants(),
          fetchLocalDevicePolicies(),
          operationReviews(),
          fetchLocalApprovals(),
          fetchLocalProposals(),
          fileProposals().catch(() => []),
          fetchLocalFiles(),
        ]);
        if (seq !== refreshSeq.current) {
          return false;
        }
        setStatus(nextStatus);
        setDevices(nextDevices);
        const updates = deviceChanges(lastDevices.current, nextDevices, Date.now());
        lastDevices.current = nextDevices;
        if (updates.length) setConnections(previous => [...previous, ...updates].slice(-40));
        setLeads(nextLeads.leads);
        setBulletin({ scope: nextLeads.scope, changes: nextLeads.changes });
        setEvents(nextEvents);
        setClients(nextClients);
        setGrants(nextGrants);
        setPolicies(nextPolicies);
        setOpReviews(nextOpReviews);
        setApprovals(nextApprovals);
        setProposals(nextProposals);
        setFileRequests(nextFileRequests);
        setFiles(nextFiles);
        setLastSync(formatClock(new Date().toISOString(), lang));
        const id = detailIdRef.current;
        const guideId = wizardIdRef.current;
        const request = wizardRequest.current;
        let guide: Wizard | undefined;
        if (id !== "") {
          const next = await fetchLocalDeviceDetail(id);
          if (seq !== refreshSeq.current) return false;
          if (detailIdRef.current === id) setDetail(next);
          if (next.wizard?.deviceId === guideId) guide = next.wizard;
        }
        // Poll the server's confirmation, including changes from another console.
        // A late response cannot reopen a dismissed guide or switch devices.
        if (guideId) {
          guide ??= await fetchWizard(guideId);
          if (seq !== refreshSeq.current) return false;
          if (wizardIdRef.current === guideId && wizardRequest.current === request && guide.deviceId === guideId) {
            updateWizard(guide);
          }
        }
        setSyncError("");
        return true;
      } catch (cause) {
        if (seq !== refreshSeq.current) {
          return false;
        }
        setSyncError(cause instanceof Error ? cause.message : "the console API is unreachable");
        return false;
      }
    },
    [lang],
  );

  const onSweepEnd = useCallback(() => {
    setScanFailed(false);
    return refresh();
  }, [refresh]);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      if (!document.hidden) void refresh();
    }, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const openId = params.get("device");
    if (openId === null || openId === "") {
      return;
    }
    detailIdRef.current = openId;
    void fetchLocalDeviceDetail(openId)
      .then((next) => {
        if (detailIdRef.current === openId) setDetail(next);
      })
      .catch((cause) => {
        if (detailIdRef.current !== openId) return;
        setActionError(cause instanceof Error ? cause.message : "API");
        detailIdRef.current = "";
      });
    if (params.get("wizard") === "1") {
      void fetchWizard(openId)
        .then((next) => {
          if (detailIdRef.current === openId) setWizard(next);
        })
        .catch(() => {
          /* the wizard is optional for a deep link */
        });
    }
  }, []);

  const pushReceipt = useCallback((result: ActionResult) => {
    setReceipts((current) => [result, ...current].slice(0, 3));
  }, []);

  /** act runs one operator action, refreshes the console and rethrows so a
   *  caller can clear its form only when the action really succeeded. */
  const act = useCallback(
    async (action: () => Promise<unknown>) => {
      setBusy(true);
      setMismatch(null);
      try {
        await action();
        setActionError("");
        await refresh();
      } catch (cause) {
        if (cause instanceof ApiError) {
          const diff = cause.payload.hostKeyMismatch;
          if (diff !== undefined && typeof diff === "object") {
            setMismatch(diff as HostKeyDiff);
          }
          const tr: typeof t = (key, vars) => translate(lang, key, vars);
          setActionError(tab === "vault" ? managementError(tr, cause) : sshActionError(tr, cause, cause.message));
        } else {
          setActionError(tab === "vault" ? translate(lang, "vault.panel.error") : cause instanceof Error ? cause.message : "the request failed");
        }
        if (wizardIdRef.current) await refresh();
        throw cause;
      } finally {
        setBusy(false);
        setWorking("");
      }
    },
    [refresh, lang, tab],
  );

  const deviceActions = useMemo<DeviceActions>(
    () => ({
      probe: async (id) => {
        setWorking(id);
        await act(async () => {
          setProbe(null);
          setProbe(await probeLocalDevice(id));
        });
      },
      confirm: async (id, algorithm, fingerprint) => {
        await act(async () => {
          const request = ++wizardRequest.current;
          const guide = await confirmLocalHostKey(id, algorithm, fingerprint);
          if (wizardRequest.current === request) setWizard(guide);
          setProbe(null);
        });
      },
      guide: async (id) => {
        await act(async () => {
          const request = ++wizardRequest.current;
          const guide = await fetchWizard(id);
          if (wizardRequest.current === request) setWizard(guide);
        });
      },
      verify: async (id) => {
        setWorking(id);
        await act(async () => {
          setVerifyNote(null);
          const result = await verifyLocalDevice(id);
          setVerifyNote({ deviceId: id, online: result.online, message: result.message });
        });
      },
      reconnect: async (id) => {
        setWorking(id);
        await act(async () => {
          const result = await reconnectLocalDevice(id);
          setVerifyNote({ deviceId: id, online: result.online, message: result.message });
        });
      },
      revoke: async (id) => {
        await act(async () => {
          const result = await revokeLocalDevice(id);
          const device = devices.find((item) => item.id === id);
          setRevokeReceipt({ alias: device?.alias ?? id, result });
        });
      },
      markUnsupported: async (id, reason) => {
        await act(async () => {
          await markLocalUnsupported(id, reason);
        });
      },
      retryCleanup: async (id) => {
        await act(async () => {
          const result = await retryLocalCleanup(id);
          const device = devices.find((item) => item.id === id);
          setRevokeReceipt({ alias: device?.alias ?? id, result });
        });
      },
      declareRemoval: async (id, note) => {
        await act(async () => {
          const result = await confirmLocalCleanup(id, note);
          const device = devices.find((item) => item.id === id);
          setRevokeReceipt({ alias: device?.alias ?? id, result });
        });
      },
      updateAddress: async (id, nextAddress, nextPort) => {
        await act(async () => {
          await updateLocalAddress(id, nextAddress, nextPort);
          setProbe((current) => (current?.device.id === id ? null : current));
        });
      },
      details: async (id) => {
        await act(async () => {
          detailIdRef.current = id;
          const next = await fetchLocalDeviceDetail(id);
          if (detailIdRef.current === id) setDetail(next);
        });
      },
    }),
    [act, devices],
  );

  const guard = async (run: () => Promise<void>) => {
    try {
      await run();
    } catch {
      /* the console already reported the refusal */
    }
  };

  const pendingProposals = useMemo(() => proposals.filter((proposal) => proposal.status === "pending"), [proposals]);

  const approveProposal = async (id: string, alias: string, username: string) => {
    let deviceId = "";
    try {
      await act(async () => {
        const response = await approveLocalProposal(id, alias, username);
        deviceId = response.device.id;
      });
    } catch {
      return;
    }
    if (deviceId !== "") {
      try {
        await act(async () => {
          navigate("devices");
          view.openMap(deviceId);
          setWorking(deviceId);
          setProbe(await probeLocalDevice(deviceId));
        });
      } catch {
        /* the approval succeeded; the probe error is already shown */
      }
    }
  };

  const rejectProposal = async (id: string) => {
    await guard(async () => {
      await act(async () => {
        await rejectLocalProposal(id);
      });
    });
  };

  const forgetPassword = (id: string) => act(() => forgetRootPassword(id));

  const installDeviceKey = async (deviceId: string, password: string, options?: KeyInstallOptions): Promise<VerifyResult> => {
    let result: VerifyResult | undefined;
    await act(async () => {
      result = await installLocalKey(deviceId, password, options);
      setVerifyNote({ deviceId, online: result.online, message: result.message });
    });
    if (result === undefined) {
      throw new Error("the password install returned no result");
    }
    return result;
  };

  const keyringBlocked = status !== null && (!status.keyring.available || status.keyring.locked === true);
  const stop = status?.emergencyStop === true;
  const auditBroken = status !== null && status.auditWritable === false;
  const cardChecks = useCardInspections(refresh,
    busy || stop || stopping || keyringBlocked || auditBroken || !!syncError, devices);

  const closeDetail = () => {
    wizardRequest.current++;
    detailIdRef.current = "";
    setDetail(null);
  };
  const navigate = (next: Tab) => {
    setGrantTarget(undefined);
    if (next !== "devices") {
      closeDetail();
      setWizard(null);
    }
    if (next === "devices" && view.mapOpen) view.showBeacon();
    setTab(next);
    window.scrollTo(0, 0);
    requestAnimationFrame(() => document.querySelector<HTMLElement>(".tab.on")?.focus({ preventScroll: true }));
  };
  const openSelected = (d: OnboardDevice) => {
    closeDetail();
    setWizard(null);
    navigate("devices");
    view.openMap(d.id);
  };
  const openGrants = (deviceId: string, clientId = "") => {
    navigate("vault");
    setGrantTarget({ deviceId, clientId });
    requestAnimationFrame(() => {
      const panel = document.getElementById("grant");
      panel?.focus({ preventScroll: true });
      panel?.scrollIntoView?.({ block: "start" });
    });
  };
  // Return directly to the newly registered device, even when another
  // device was pinned. The operator still starts the fingerprint probe.
  const showRegistered = async (device: OnboardDevice) => {
    const { id } = device;
    setDevices((current) => current.some((d) => d.id === id) ? current : [...current, device]);
    setProbe(null);
    navigate("devices");
    view.openMap(id);
    if (device.protocol === "ssh" || device.protocol === "adb-tls") {
      const request = ++wizardRequest.current;
      // Registration already succeeded. A failed guide fetch must not invite a duplicate registration.
      const guide = await fetchWizard(id).catch(() => null);
      if (guide?.deviceId === id && request === wizardRequest.current) setWizard(guide);
    }
  };
  const wizardDevice = devices.find(d => d.id === wizard?.deviceId);
  const awaitingDecision = approvals.filter(needsDecision).length + opReviews.filter(p=>p.status==="pending"||p.status==="preview").length;
  const notices = useMemo(() => visibleNotices([...connections, ...bulletin.changes], devices, leads), [connections, bulletin, devices, leads]);
  const unread = notices.filter(n => !read.has(n.key)).length;
  const navigation = { unread, tab, navigate, local: true, pending: awaitingDecision + pendingProposals.length + fileRequests.length };
  useEffect(() => {
    if (actionError || stopError)
      document.querySelector(".shell > .notice[role=alert]")?.scrollIntoView({ block: "nearest" });
  }, [actionError, stopError]);

  const engage = async () => {
    if (stopping || stop) return;
    setStopping(true);
    try {
      const response = await setLocalEmergencyStop(true);
      setStatus((current) => current && { ...current, emergencyStop: response.emergencyStop });
      pushReceipt(response.result);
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
    <div
      className="shell"
      onClickCapture={(event) => {
        trigger.current = event.target instanceof Element ? event.target.closest("button") : null;
      }}
    >
      <Orbit tab={tab} map={view.mapOpen} grid={view.beaconProps.grid} day={theme === "light"} motion={motion} stopped={stop} />
      <div className="station-nav">
        <TopBar
          mode="local"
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
          scanning={scanning}
          scanDone={scanDone}
          lastSync={lastSync}
          onRefresh={() => refresh(true)}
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
      {auditBroken && (
        <div role="alert" className="notice stop">
          {t("stat.audit.broken")} · {t("stat.audit.bad")}
        </div>
      )}
      <Receipts receipts={receipts} onDismissReceipts={() => setReceipts([])} />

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

      {keyringBlocked && (
        <div className="notice stop">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">
              {status?.keyring.locked ? t("stat.keyring.locked") : t("stat.keyring.unavailable")}
            </span>
            <span>
              {t("stat.keyring.reason")}: {status?.keyring.reason}
            </span>
          </div>
        </div>
      )}

      {mismatch !== null && (
        <article className="card stop-on">
          <div className="card-head">
            <div>
              <p className="eyebrow">{t("mismatch.title")}</p>
              <h2 className="card-title">{t("mismatch.title")}</h2>
              <p className="card-sub">{t("mismatch.body")}</p>
            </div>
          </div>
          <div className="diff-grid">
            <div className="fingerprint">
              <span className="block-title">{t("mismatch.expected")}</span>
              <span className="fingerprint-value">
                {mismatch.expectedAlgorithm} {mismatch.expectedFingerprint}
              </span>
            </div>
            <div className="fingerprint">
              <span className="block-title">{t("mismatch.presented")}</span>
              <span className="fingerprint-value">
                {mismatch.presentedAlgorithm} {mismatch.presentedFingerprint}
              </span>
            </div>
          </div>
          <p className="hint">{t("mismatch.hint")}</p>
        </article>
      )}

      {status === null ? (
        !syncError && (
          <p className="empty" role="status">
            {t("common.loading")}
          </p>
        )
      ) : (
        <>
          <div className="ht-shortcuts">
            <GlobalTools devices={devices} openDevice={openSelected} navigate={navigate} />
            <AlertStrip devices={devices} />
          </div>
          {tab === "settings" && <Projection scene="settings"><Settings devices={devices} openDevice={openSelected}/></Projection>}
          {tab === "safety" && (
            <Projection scene="safety">
              <section className="bento security">
                <EmergencyCard
                  engaged={stop}
                  busy={stopping || (stop && busy) || status === null}
                  onEngage={() => void engage()}
                  onRelease={() =>
                    void guard(async () => {
                      await act(async () => {
                        const response = await setLocalEmergencyStop(false);
                        setStatus((current) => current && { ...current, emergencyStop: response.emergencyStop });
                        setStopError("");
                        pushReceipt(response.result);
                      });
                    })
                  }
                />

                <ModeCard
                  mode="local"
                  networkProbing={status?.networkProbing === true}
                  sshKeysRead={status?.sshKeysRead === true}
                  externalModelCall={status?.externalModelCall === true}
                />
                <KeyringCard keyring={status?.keyring} />
                <AuditCard auditWritable={status?.auditWritable} />
                <PolicyCard
                  policyVersion={status?.policyVersion ?? ""}
                  deviceCount={status?.deviceCount ?? devices.length}
                  pendingApprovals={awaitingDecision}
                  pendingCleanups={status?.pendingCleanups}
                  discoveryEnabled={status?.discoveryEnabled}
                />
              </section>
            </Projection>
          )}
          {revokeReceipt !== null && (
            <div className={revokeReceipt.result.cleaned ? "notice ok" : "notice warn"}>
              <span className="notice-dot" />
              <div className="notice-body">
                <span className="notice-title">
                  {t("ld.revoke")} · {revokeReceipt.alias}
                </span>
                <span>
                  {revokeReceipt.result.cleaned ? t("ld.revoke.cleaned") : t("ld.revoke.pending")}
                  {revokeReceipt.result.voidedApprovals > 0
                    ? ` ${t("ld.revoke.voided", { count: revokeReceipt.result.voidedApprovals })}`
                    : ""}
                </span>
                {revokeReceipt.result.detail !== undefined && (
                  <span className="hint">{revokeReceipt.result.detail}</span>
                )}
                {revokeReceipt.result.cleanupVerification !== undefined && (
                  <span className="hint">
                    {revokeReceipt.result.cleanupVerification === "remote_verified"
                      ? t("ld.cleanupVerified")
                      : t("ld.cleanupDeclared")}
                  </span>
                )}
              </div>
            </div>
          )}

          {tab === "discovery" && (
            <div className="stack">
              <div className="btn-row">
                <button className="btn" type="button" aria-pressed={!credentialView} onClick={()=>setCredentialView(false)}>{t("disc.title")}</button>
                <button className="btn" type="button" aria-pressed={credentialView} disabled={!devices.length} onClick={()=>setCredentialView(true)}>{t("m1.credentials")} · {devices.length}</button>
              </div>
              {credentialView && devices.length ? <Intake mode="credentials" devices={devices} busy={busy || stop || stopping || auditBroken || !!syncError} act={act} open={showRegistered} /> : <>
              <CandidateReview leads={leads} busy={busy || stopping || stop || auditBroken || !!syncError} act={act} />
              <details className="card registration">
                <summary>＋ {t("reg.title")}</summary>
                <div className="card-head">
                  <div>
                    <p className="eyebrow">{t("reg.title")}</p>
                    <h3 className="card-title">{t("reg.title")}</h3>
                    <p className="card-sub">{t("reg.sub")}</p>
                  </div>
                </div>
                {osFamily === "linux" && (
                  <RouterGuide hint={routerHint([alias, address])} active={openWrt} disabled={busy}
                    onChange={(selected) => {
                      setOpenWrt(selected);
                      if (selected && !port.trim()) setPort("22");
                    }} />
                )}
                <div className="form-grid">
                  <label className="field">
                    <span>{t("reg.alias")}</span>
                    <input className="input" value={alias} onChange={(event) => setAlias(event.target.value)} />
                  </label>
                  <label className="field">
                    <span>{t("disc.group")}</span>
                    <input className="input" value={group} onChange={(event) => setGroup(event.target.value)} />
                  </label>
                  <label className="field">
                    <span>{t("reg.address")}</span>
                    <input className="input" value={address} onChange={(event) => setAddress(event.target.value)} />
                  </label>
                  <label className="field">
                    <span>{isAndroid ? t("reg.port.adb") : t("reg.port")}</span>
                    <input
                      className="input"
                      inputMode="numeric"
                      value={port}
                      placeholder={isAndroid && protocol === "adb-tls" ? t("reg.port.adb") : ""}
                      onChange={(event) => setPort(event.target.value)}
                    />
                    {isAndroid && protocol === "adb-tls" && <span className="hint">{t("reg.port.adbTlsHint")}</span>}
                  </label>
                  {!isAndroid && (
                    <label className="field">
                      <span>{openWrt ? t("disc.user") : t("reg.user")}</span>
                      <input className="input" readOnly={openWrt} value={openWrt ? account : username} onChange={(event) => setUsername(event.target.value)} />
                    </label>
                  )}
                  <label className="field">
                    <span>{t("reg.os")}</span>
                    <select
                      className="select"
                      value={osFamily}
                      onChange={(event) => selectOS(event.target.value as OSFamily)}
                    >
                      <option value="linux">{t("reg.os.linux")}</option>
                      <option value="macos">{t("reg.os.macos")}</option>
                      <option value="windows">{t("reg.os.windows")}</option>
                      <option value="android">{t("reg.os.android")}</option>
                    </select>
                  </label>
                  {isAndroid && (
                    <label className="field">
                      <span>{t("reg.protocol")}</span>
                      <select
                        className="select"
                        value={protocol}
                        onChange={(event) => selectProtocol(event.target.value as DeviceProtocol)}
                      >
                        <option value="adb-tls">{t("reg.protocol.adb-tls")}</option>
                        <option value="adb-tcp">{t("reg.protocol.adb-tcp")}</option>
                      </select>
                      <span className="hint">{t("reg.user.adb")}</span>
                    </label>
                  )}
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={registerDisabled}
                    onClick={() =>
                      void guard(async () => {
                        const nextProtocol: DeviceProtocol = isAndroid ? protocol : "ssh";
                        const nextPort = isAndroid
                          ? nextProtocol === "adb-tcp" && port.trim() === ""
                            ? 5555
                            : Number(port)
                          : Number(port) || 22;
                        const nextUsername = isAndroid ? "adb" : account;
                        await act(async () => {
                          const device = await addLocalDevice(
                            alias.trim(),
                            address.trim(),
                            nextPort,
                            nextUsername,
                            osFamily,
                            nextProtocol,
                            group.trim(),
                            openWrt ? "openwrt" : undefined,
                          );
                          await showRegistered(device);
                        });
                        setAlias("");
                        setGroup("");
                        setAddress("");
                        setUsername("");
                        setOpenWrt(false);
                      })
                    }
                  >
                    {t("reg.submit")}
                  </button>
                </div>
              </details>

              <Intake mode="bulk" devices={devices} busy={busy || stop || stopping || auditBroken || !!syncError}
                act={act} open={showRegistered} />
              <Discovery
                watch={{
                  scope: bulletin.scope, notices, unread,
                  markRead: () => setRead(new Set(notices.map(n => n.key))),
                  selectNetwork: (id, subnet, seconds) => act(() => selectDiscoveryNetwork(id, subnet, seconds)),
                }}
                leads={leads}
                discoveryEnabled={status?.discoveryEnabled === true}
                scanning={scanning}
                scanFailed={scanFailed}
                onSweepEnd={onSweepEnd}
                busy={busy}
                onToggle={(enabled) =>
                  act(async () => {
                    const active = await setLocalDiscovery(enabled);
                    setStatus(current => current && { ...current, discoveryEnabled: active });
                    if (active) {
                      await scan();
                    }
                  })
                }
                onScan={() => act(scan)}
                onRestore={id => act(() => restoreLead(id))}
                onIgnore={(id) =>
                  act(async () => {
                    await ignoreLead(id);
                  })
                }
                onUnsupported={(id, reason) =>
                  act(async () => {
                    await markLeadUnsupported(id, reason);
                  })
                }
                onAdopt={(id, user, alias, profile, sshPort) =>
                  act(async () => {
                    const device = await adoptLead(id, user, alias, profile, sshPort);
                    await showRegistered(device);
                  })
                }
                onCorrect={(id, correction) =>
                  act(async () => {
                    await correctLocalLead(id, correction);
                  })
                }
              />
              </>}
            </div>
          )}
          {tab === "devices" && (
            <div className="stack workspace" data-working={!!working}>
              {(view.mapOpen || !devices.length) && (
                <Overview
                  mapOpen={view.mapOpen}
                  showBeacon={view.showBeacon}
                  cardChecks={cardChecks}
                  {...navigation}
                  total={devices.length}
                  online={devices.filter(isConnected).length}
                >
                  <Topology
                    {...view.mapProps}
                    groupBusy={busy}
                    moveGroup={async (targets, group) => {
                      let changed = 0;
                      await act(async () => { changed = (await moveDeviceGroup(targets, group)).changed; });
                      return changed;
                    }}
                    onAccess={openGrants}
                    working={working}
                    renderDevice={(device) => (
                      <LocalDeviceCard
                        key={device.id}
                        stopped={stop || stopping}
                        cardChecks={cardChecks}
                        device={device}
                        busy={busy}
                        probe={probe}
                        verifyNote={verifyNote !== null && verifyNote.deviceId === device.id ? verifyNote : null}
                        actions={deviceActions}
                      />
                    )}
                    clients={clients}
                    devices={devices}
                    grants={grants}
                    events={events}
                    stale={!!syncError}
                    navigate={navigate}
                    emergencyStop={stop || stopping}
                    keyringBlocked={keyringBlocked}
                    auditBroken={auditBroken}
                    pendingApprovals={navigation.pending}
                    policies={policies}
                    checks={cardChecks}
                    covered={!!(wizard || detail)}
                  />
                </Overview>
              )}
              {wizard !== null && (
                <Surface trigger={trigger} key={"wizard-" + wizard.deviceId} close={() => setWizard(null)}>
                  <TakeoverWizard
                    key={JSON.stringify([wizard.osFamily, wizard.deviceId, wizard.hostKeyFingerprint, wizard.address, wizard.port, wizard.username])}
                    wizard={wizard}
                    identity={wizardDevice ? { device: wizardDevice, updateAddress: deviceActions.updateAddress, probe: deviceActions.probe, confirm: deviceActions.confirm } : undefined}
                    onForgetPassword={forgetPassword}
                    feedback={verifyNote?.deviceId === wizard.deviceId ? verifyNote : undefined}
                    busy={busy || stop || stopping || keyringBlocked || auditBroken || !!syncError}
                    onVerify={
                      devices.some(
                        (device) =>
                          device.id === wizard.deviceId &&
                          (device.adoption === "managed" || device.adoption === "pairable"),
                      )
                        ? () => guard(() => deviceActions.verify(wizard.deviceId))
                        : undefined
                    }
                    onVault={() => openGrants(wizard.deviceId)}
                    onClose={() => setWizard(null)}
                    onPlatform={(guide, family) => act(() => correctPlatform(guide, family))}
                    onInstallKey={installDeviceKey}
                  />
                </Surface>
              )}

              {detail !== null && (
                <Surface trigger={trigger} key={"detail-" + detail.device.id} close={closeDetail}>
                  <DeviceDetail
                    detail={detail}
                    onInspect={act}
                    policy={policies.find((p) => p.deviceId === detail.device.id)}
                    onForgetPassword={forgetPassword}
                    feedback={verifyNote?.deviceId === detail.device.id ? verifyNote : undefined}
                    clients={clients}
                    busy={busy}
                    onClose={closeDetail}
                    onWizard={deviceActions.guide}
                    onPlatform={(guide, family) => act(() => correctPlatform(guide, family))}
                    onUpdateMetadata={(id, nextAlias, nextGroup) =>
                      act(async () => {
                        await updateLocalDeviceMetadata(id, nextAlias, nextGroup);
                      })
                    }
                    onPause={(id, reason) =>
                      act(async () => {
                        await pauseLocalDevice(id, reason);
                      })
                    }
                    onResume={(id) =>
                      act(async () => {
                        await resumeLocalDevice(id);
                      })
                    }
                    onRetest={(id) =>
                      act(async () => {
                        setWorking(id);
                        const result = await reconnectLocalDevice(id);
                        setVerifyNote({ deviceId: id, online: result.online, message: result.message });
                      })
                    }
                    onRevoke={(id) =>
                      act(async () => {
                        const result = await revokeLocalDevice(id);
                        const device = devices.find((item) => item.id === id);
                        setRevokeReceipt({ alias: device?.alias ?? id, result });
                      })
                    }
                    onRemove={(id) =>
                      act(async () => {
                        await removeLocalDevice(id);
                        detailIdRef.current = "";
                        setDetail(null);
                      })
                    }
                    onRetryCleanup={(id) =>
                      act(async () => {
                        const result = await retryLocalCleanup(id);
                        const device = devices.find((item) => item.id === id);
                        setRevokeReceipt({ alias: device?.alias ?? id, result });
                      })
                    }
                    onDeclareRemoval={(id, note) =>
                      act(async () => {
                        const result = await confirmLocalCleanup(id, note);
                        const device = devices.find((item) => item.id === id);
                        setRevokeReceipt({ alias: device?.alias ?? id, result });
                      })
                    }
                    onRevokeGrant={(clientId, deviceId) =>
                      act(async () => {
                        const response = await revokeLocalGrant(clientId, deviceId);
                        pushReceipt(response.result);
                      })
                    }
                    onOpenVault={() => openGrants(detail.device.id)}
                  />
                </Surface>
              )}

              {!view.mapOpen && (
                <Fleet
                  {...view.homeProps}
                  beacon={{
                    ...view.beaconProps,
                    day: theme === "light",
                    motion,
                    stopped: stop || stopping,
                    cardChecks,
                    scanning,
                    discover: () => navigate("discovery"),
                    scan: status?.discoveryEnabled ? () => void guard(() => act(scan)) : undefined,
                  }}
                  busy={busy}
                  devices={devices}
                  empty={t("ld.empty")}
                  kind={(d) =>
                    proposals.find((p) => p.deviceId === d.id && p.status === "approved")?.deviceKind ||
                    (d.sshProfile === "openwrt" ? "router" : d.osFamily === "android" ? "android" : d.platform)
                  }
                />
              )}
            </div>
          )}

          {tab === "vault" && (
            <Projection scene="vault">
              <Vault
                initialGrant={grantTarget}
                refresh={refresh}
                clients={clients}
                grants={grants}
                policies={policies}
                devices={devices}
                files={files}
                busy={busy}
                created={created}
                onStored={() => setCreated(null)}
                onCreateClient={(name, allowDiscoveryRead, allowOnboardingRequest) =>
                  act(async () => {
                    const response = await createLocalClient(name, allowDiscoveryRead, allowOnboardingRequest);
                    setCreated({ code: response.client.code, token: response.token });
                    pushReceipt(response.result);
                  })
                }
                onRevokeClient={async (id) => {
                  let pending = false;
                  await act(async () => {
                    const response = await revokeLocalClient(id);
                    pending = !!response.result.credentialCleanupPending;
                    pushReceipt(response.result);
                  });
                  return pending;
                }
                }
                onPauseClient={(id) =>
                  act(async () => {
                    const response = await pauseLocalClient(id);
                    pushReceipt(response.result);
                  })
                }
                onResumeClient={(id) =>
                  act(async () => {
                    const response = await resumeLocalClient(id);
                    pushReceipt(response.result);
                  })
                }
                onFetchInstructions={(id) => fetchClientInstructions(id)}
                onSelfCheck={(id) => runClientSelfCheck(id)}
                onFetchPreview={(id) => fetchClientPreview(id)}
                onUpdateCapabilities={(id, next) =>
                  act(async () => {
                    const response = await updateLocalClientCapabilities(id, next);
                    pushReceipt(response.result);
                  })
                }
                onSaveGrant={(clientId, deviceId, actions: Action[], access) =>
                  act(async () => {
                    const response = await setLocalGrant(clientId, deviceId, actions, access);
                    pushReceipt(response.result);
                  })
                }
                onRevokeGrant={(clientId, deviceId) =>
                  act(async () => {
                    const response = await revokeLocalGrant(clientId, deviceId);
                    pushReceipt(response.result);
                  })
                }
                onSavePolicy={(deviceId, mounts, services) =>
                  act(async () => {
                    const response = await setLocalDevicePolicy(deviceId, mounts, services);
                    pushReceipt(response.result);
                  })
                }
                onRegisterFile={(deviceId, path, label, allowChange) =>
                  act(async () => {
                    await registerLocalFile(deviceId, path, label, allowChange);
                  })
                }
                onDeleteFile={(deviceId, fileRef) =>
                  act(async () => {
                    await deleteLocalFile(deviceId, fileRef);
                  })
                }
                onReadFile={(deviceId, fileRef) => readLocalFile(deviceId, fileRef)}
                fileDownloadURL={(deviceId, fileRef) => localFileDownloadURL(deviceId, fileRef)}
              />
            </Projection>
          )}

          {tab === "approvals" && (
            <Projection scene="approvals">
              <div className="stack">
                <OperationReviews items={opReviews} refresh={()=>void refresh()}/>
                <FileProposals rows={fileRequests} refresh={() => void refresh()} />
                {pendingProposals.length > 0 && (
                  <PendingProposals
                    proposals={pendingProposals}
                    leads={leads}
                    busy={busy}
                    onApprove={approveProposal}
                    onReject={rejectProposal}
                  />
                )}

                <div className="section-head">
                  <div>
                    <h2 className="section-title">{t("appr.title")}</h2>
                    <p className="section-sub">{t("appr.sub")}</p>
                  </div>
                </div>
                <ApprovalCards
                  approvals={approvals}
                  busy={busy}
                  onDecide={(requestId, approve) =>
                    void guard(async () => {
                      await act(async () => {
                        await decideLocalApproval(requestId, approve);
                      });
                    })
                  }
                />
              </div>
            </Projection>
          )}
          {tab === "tasks" && <Projection scene="tasks"><Tasks devices={devices} pending={navigation.pending} review={()=>navigate("approvals")} disabled={busy || stop || stopping || keyringBlocked || auditBroken || !!syncError}/></Projection>}
          {tab === "audit" && (
            <Projection scene="audit">
              <div className="stack">
                <div className="section-head">
                  <div>
                    <h2 className="section-title">{t("audit.title")}</h2>
                    <p className="section-sub">{t("audit.sub")}</p>
                  </div>
                </div>
                <article className="card">
                  <AuditTimeline events={events} />
                </article>
              </div>
            </Projection>
          )}
        </>
      )}
      <footer className="footer">
        <p>{t("footer.local")}</p>
        <p>{t("footer.csp")}</p>
      </footer>
    </div>
  );
}
