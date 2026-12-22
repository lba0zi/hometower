import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  addLocalDevice,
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
  fetchWizard,
  ignoreLead,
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
  setLocalEmergencyStop,
  setLocalGrant,
  updateLocalAddress,
  updateLocalClientCapabilities,
  updateLocalDeviceMetadata,
  verifyLocalDevice,
} from "./api";
import ApprovalCards from "./components/ApprovalCards";
import AuditTimeline from "./components/AuditTimeline";
import DeviceDetail from "./components/DeviceDetail";
import Discovery from "./components/Discovery";
import { AuditCard, EmergencyCard, KeyringCard, ModeCard, PolicyCard } from "./components/HeroCards";
import LocalDeviceCard from "./components/LocalDeviceCard";
import type { DeviceActions } from "./components/LocalDeviceCard";
import PendingProposals from "./components/PendingProposals";
import TakeoverWizard from "./components/TakeoverWizard";
import TopBar from "./components/TopBar";
import type { Theme } from "./components/TopBar";
import Topology from "./components/Topology";
import type { TopoClient, TopoDevice } from "./components/Topology";
import Vault from "./components/Vault";
import { formatClock } from "./format";
import { useT } from "./i18n";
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
  VerifyResult,
  Wizard,
} from "./types";

const REFRESH_MS = 8000;

type Tab = "devices" | "vault" | "approvals";

interface LocalConsoleProps {
  lang: Lang;
  onLang: (lang: Lang) => void;
  theme: Theme;
  onTheme: (theme: Theme) => void;
}

export default function LocalConsole({ lang, onLang, theme, onTheme }: LocalConsoleProps) {
  const t = useT();
  const [status, setStatus] = useState<LocalStatus | null>(null);
  const [devices, setDevices] = useState<OnboardDevice[]>([]);
  const [leads, setLeads] = useState<DiscoveryLead[]>([]);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [clients, setClients] = useState<AgentClient[]>([]);
  const [grants, setGrants] = useState<AgentGrant[]>([]);
  const [policies, setPolicies] = useState<DevicePolicy[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [proposals, setProposals] = useState<OnboardingProposal[]>([]);
  const [files, setFiles] = useState<RegisteredFile[]>([]);
  const [wizard, setWizard] = useState<Wizard | null>(null);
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
  const [syncing, setSyncing] = useState<boolean>(false);
  const [lastSync, setLastSync] = useState<string>("");
  const [tab, setTab] = useState<Tab>("devices");

  const [alias, setAlias] = useState<string>("");
  const [group, setGroup] = useState<string>("");
  const [address, setAddress] = useState<string>("");
  const [port, setPort] = useState<string>("22");
  const [username, setUsername] = useState<string>("");
  const [osFamily, setOsFamily] = useState<OSFamily>("linux");
  const [protocol, setProtocol] = useState<DeviceProtocol>("ssh");
  const isAndroid = osFamily === "android";
  const androidPort = Number(port);
  const androidPortValid =
    Number.isInteger(androidPort) && androidPort >= 1 && androidPort <= 65535;
  const registerDisabled =
    busy ||
    alias.trim() === "" ||
    address.trim() === "" ||
    (isAndroid ? (protocol === "adb-tls" ? !androidPortValid : port.trim() !== "" && !androidPortValid) : username.trim() === "");

  const selectOS = (value: OSFamily) => {
    setOsFamily(value);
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

  const refresh = useCallback(async () => {
    const seq = ++refreshSeq.current;
    setSyncing(true);
    try {
      const [
        nextStatus,
        nextDevices,
        nextLeads,
        nextEvents,
        nextClients,
        nextGrants,
        nextPolicies,
        nextApprovals,
        nextProposals,
        nextFiles,
      ] = await Promise.all([
        fetchLocalStatus(),
        fetchLocalDevices(),
        fetchLocalLeads(),
        fetchLocalAudit(),
        fetchLocalClients(),
        fetchLocalGrants(),
        fetchLocalDevicePolicies(),
        fetchLocalApprovals(),
        fetchLocalProposals(),
        fetchLocalFiles(),
      ]);
      if (seq !== refreshSeq.current) {
        return;
      }
      setStatus(nextStatus);
      setDevices(nextDevices);
      setLeads(nextLeads);
      setEvents(nextEvents);
      setClients(nextClients);
      setGrants(nextGrants);
      setPolicies(nextPolicies);
      setApprovals(nextApprovals);
      setProposals(nextProposals);
      setFiles(nextFiles);
      if (detailIdRef.current !== "") {
        try {
          setDetail(await fetchLocalDeviceDetail(detailIdRef.current));
        } catch {
          detailIdRef.current = "";
          setDetail(null);
        }
      }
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
    const params = new URLSearchParams(window.location.search);
    const openId = params.get("device");
    if (openId === null || openId === "") {
      return;
    }
    detailIdRef.current = openId;
    void fetchLocalDeviceDetail(openId)
      .then((next) => setDetail(next))
      .catch(() => {
        detailIdRef.current = "";
      });
    if (params.get("wizard") === "1") {
      void fetchWizard(openId)
        .then((next) => setWizard(next))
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
          setActionError(cause.message);
        } else {
          setActionError(cause instanceof Error ? cause.message : "the request failed");
        }
        throw cause;
      } finally {
        setBusy(false);
      }
    },
    [refresh],
  );

  const deviceActions = useMemo<DeviceActions>(
    () => ({
      probe: async (id) => {
        await act(async () => {
          setProbe(await probeLocalDevice(id));
        });
      },
      confirm: async (id, algorithm, fingerprint) => {
        await act(async () => {
          setWizard(await confirmLocalHostKey(id, algorithm, fingerprint));
        });
      },
      guide: async (id) => {
        await act(async () => {
          setWizard(await fetchWizard(id));
        });
      },
      verify: async (id) => {
        await act(async () => {
          const result = await verifyLocalDevice(id);
          setVerifyNote({ deviceId: id, online: result.online, message: result.message });
        });
      },
      reconnect: async (id) => {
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
        });
      },
      details: async (id) => {
        await act(async () => {
          detailIdRef.current = id;
          setDetail(await fetchLocalDeviceDetail(id));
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

  const openApprovals = useMemo(
    () =>
      approvals.filter(
        (approval) =>
          approval.decision === "pending" || (approval.decision === "approved" && approval.consumedAt === undefined),
      ),
    [approvals],
  );

  const pendingProposals = useMemo(
    () => proposals.filter((proposal) => proposal.status === "pending"),
    [proposals],
  );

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

  const installKeyWithPassword = async (deviceId: string, password: string): Promise<VerifyResult> => {
    let result: VerifyResult | undefined;
    await act(async () => {
      result = await installLocalKey(deviceId, password);
      setVerifyNote({ deviceId, online: result.online, message: result.message });
    });
    if (result === undefined) {
      throw new Error("the password install returned no result");
    }
    return result;
  };

  const topoClients = useMemo<TopoClient[]>(
    () => clients.map((client) => ({ code: client.code, revoked: client.revoked })),
    [clients],
  );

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
  const auditBroken = status !== null && status.auditWritable === false;

  return (
    <div className="shell">
      <TopBar
        mode="local"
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

      {keyringBlocked && (
        <div className="notice stop">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">{t("stat.keyring.unavailable")}</span>
            <span>{t("stat.keyring.reason")}: {status?.keyring.reason}</span>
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
              <span className={openApprovals.length > 0 ? "chip warn" : "chip"}>
                {t("stat.policy.pending")} {openApprovals.length}
              </span>
            </div>
          </div>
          <Topology
            clients={topoClients}
            devices={topoDevices}
            emergencyStop={stop}
            keyringBlocked={keyringBlocked}
            auditBroken={auditBroken}
            policyVersion={status?.policyVersion ?? ""}
            pendingApprovals={openApprovals.length}
          />
        </article>

        <EmergencyCard
          engaged={stop}
          busy={busy || status === null}
          onEngage={() =>
            void guard(async () => {
              await act(async () => {
                const response = await setLocalEmergencyStop(true);
                pushReceipt(response.result);
              });
            })
          }
          onRelease={() =>
            void guard(async () => {
              await act(async () => {
                const response = await setLocalEmergencyStop(false);
                pushReceipt(response.result);
              });
            })
          }
          receipts={receipts}
          onDismissReceipts={() => setReceipts([])}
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
          pendingApprovals={openApprovals.length}
          pendingCleanups={status?.pendingCleanups}
          discoveryEnabled={status?.discoveryEnabled}
        />
      </section>

      {tab !== "approvals" && (
        <section className="section">
          <div className="section-head">
            <div>
              <h2 className="section-title">{t("tab.pending")}</h2>
              <p className="section-sub">{t("appr.sub")}</p>
            </div>
            <div className="section-tools">
              <span className={openApprovals.length > 0 ? "chip warn" : "chip ok"}>
                {t("stat.policy.pending")} {openApprovals.length}
              </span>
            </div>
          </div>
          <ApprovalCards
            approvals={openApprovals}
            busy={busy}
            onDecide={(requestId, approve) =>
              void guard(async () => {
                await act(async () => {
                  await decideLocalApproval(requestId, approve);
                });
              })
            }
          />
        </section>
      )}

      <nav className="tabs" aria-label={t("tab.devices")}>
        <button type="button" className={tab === "devices" ? "tab on" : "tab"} onClick={() => setTab("devices")}>
          {t("tab.devices")}
          <span className="tab-count">{devices.length}</span>
        </button>
        <button type="button" className={tab === "vault" ? "tab on" : "tab"} onClick={() => setTab("vault")}>
          {t("tab.vault")}
          <span className="tab-count">{clients.length}</span>
        </button>
        <button type="button" className={tab === "approvals" ? "tab on" : "tab"} onClick={() => setTab("approvals")}>
          {t("tab.approvals")}
          <span className={openApprovals.length > 0 ? "tab-count alert" : "tab-count"}>{openApprovals.length}</span>
        </button>
      </nav>

      {tab === "devices" && (
        <div className="stack">
          {pendingProposals.length > 0 && (
            <PendingProposals
              proposals={pendingProposals}
              leads={leads}
              busy={busy}
              onApprove={approveProposal}
              onReject={rejectProposal}
            />
          )}

          <Discovery
            leads={leads}
            discoveryEnabled={status?.discoveryEnabled === true}
            busy={busy}
            onToggle={(enabled) =>
              act(async () => {
                await setLocalDiscovery(enabled);
                if (enabled) {
                  await scanLocalLeads();
                }
              })
            }
            onScan={() =>
              act(async () => {
                await scanLocalLeads();
              })
            }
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
            onAdopt={(id, user, alias) =>
              act(async () => {
                await adoptLead(id, user, alias);
              })
            }
            onCorrect={(id, correction) =>
              act(async () => {
                await correctLocalLead(id, correction);
              })
            }
          />

          {detail !== null && (
            <DeviceDetail
              detail={detail}
              clients={clients}
              busy={busy}
              onClose={() => {
                detailIdRef.current = "";
                setDetail(null);
              }}
              onWizard={(id) =>
                act(async () => {
                  setWizard(await fetchWizard(id));
                })
              }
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
              onOpenVault={() => setTab("vault")}
            />
          )}

          <article className="card">
            <div className="card-head">
              <div>
                <p className="eyebrow">{t("reg.title")}</p>
                <h3 className="card-title">{t("reg.title")}</h3>
                <p className="card-sub">{t("reg.sub")}</p>
              </div>
            </div>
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
                  value={port}
                  placeholder={isAndroid && protocol === "adb-tls" ? t("reg.port.adb") : ""}
                  onChange={(event) => setPort(event.target.value)}
                />
                {isAndroid && protocol === "adb-tls" && (
                  <span className="hint">{t("reg.port.adbTlsHint")}</span>
                )}
              </label>
              {!isAndroid && (
                <label className="field">
                  <span>{t("reg.user")}</span>
                  <input className="input" value={username} onChange={(event) => setUsername(event.target.value)} />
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
                    const nextUsername = isAndroid ? "adb" : username.trim();
                    await act(async () => {
                      await addLocalDevice(
                        alias.trim(),
                        address.trim(),
                        nextPort,
                        nextUsername,
                        osFamily,
                        nextProtocol,
                        group.trim(),
                      );
                    });
                    setAlias("");
                    setGroup("");
                    setAddress("");
                    setUsername("");
                  })
                }
              >
                {t("reg.submit")}
              </button>
            </div>
          </article>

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
                {revokeReceipt.result.detail !== undefined && <span className="hint">{revokeReceipt.result.detail}</span>}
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

          {wizard !== null && (
            <TakeoverWizard
              wizard={wizard}
              onClose={() => setWizard(null)}
              onInstallKey={installKeyWithPassword}
            />
          )}

          <div className="section-head">
            <div>
              <h2 className="section-title">{t("ld.title")}</h2>
              <p className="section-sub">{t("ld.sub")}</p>
            </div>
            <div className="section-tools">
              <span className="chip">{devices.length}</span>
            </div>
          </div>

          {devices.length === 0 ? (
            <p className="empty">{t("ld.empty")}</p>
          ) : (
            <div className="device-grid">
              {devices.map((device) => (
                <LocalDeviceCard
                  key={device.id}
                  device={device}
                  busy={busy}
                  probe={probe}
                  verifyNote={verifyNote !== null && verifyNote.deviceId === device.id ? verifyNote : null}
                  actions={deviceActions}
                />
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "vault" && (
        <Vault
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
          onRevokeClient={(id) =>
            act(async () => {
              const response = await revokeLocalClient(id);
              pushReceipt(response.result);
            })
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
          onSaveGrant={(clientId, deviceId, actions: Action[]) =>
            act(async () => {
              const response = await setLocalGrant(clientId, deviceId, actions);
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
      )}

      {tab === "approvals" && (
        <div className="stack">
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
      )}

      <footer className="footer">
        <p>{t("footer.local")}</p>
        <p>{t("footer.csp")}</p>
      </footer>
    </div>
  );
}
