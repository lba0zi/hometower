import { MCPSetup, MCPConfig, managementError } from "./MCPSetup";
import { CodeLabel, labelFor } from "./CodeLabel";
import { Changes } from "./Changes";
import { useRef, useState } from "react";
import type {
  Action,
  AgentClient,
  AgentGrant,
  ClientInstructions,
  ClientPreview,
  ClientSelfCheck,
  DevicePolicy,
  FileReadResult,
  OnboardDevice,
  RegisteredFile,
} from "../types";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import { KeyIcon, ShieldIcon } from "./Icons";

const ALL_ACTIONS: Action[] = [
  "device_profile",
  "system_health",
  "disk_usage",
  "service_health",
  "file_read",
  "file_download",
  "config_update",
];

interface VaultProps {
  refresh: () => Promise<boolean>;
  clients: AgentClient[];
  grants: AgentGrant[];
  policies: DevicePolicy[];
  devices: OnboardDevice[];
  files: RegisteredFile[];
  busy: boolean;
  created: { code: string; token: string } | null;
  onStored: () => void;
  onCreateClient: (name: string, allowDiscoveryRead: boolean, allowOnboardingRequest: boolean) => Promise<void>;
  onRevokeClient: (id: string) => Promise<boolean>;
  onPauseClient: (id: string) => Promise<void>;
  onResumeClient: (id: string) => Promise<void>;
  onFetchInstructions: (id: string) => Promise<ClientInstructions>;
  onSelfCheck: (id: string) => Promise<ClientSelfCheck>;
  onFetchPreview: (id: string) => Promise<ClientPreview>;
  onUpdateCapabilities: (
    id: string,
    next: { allowDiscoveryRead?: boolean; allowOnboardingRequest?: boolean },
  ) => Promise<void>;
  onSaveGrant: (clientId: string, deviceId: string, actions: Action[]) => Promise<void>;
  onRevokeGrant: (clientId: string, deviceId: string) => Promise<void>;
  onSavePolicy: (deviceId: string, mounts: string[], services: string[]) => Promise<void>;
  onRegisterFile: (deviceId: string, path: string, label: string, allowChange: boolean) => Promise<void>;
  onDeleteFile: (deviceId: string, fileRef: string) => Promise<void>;
  onReadFile: (deviceId: string, fileRef: string) => Promise<FileReadResult>;
  fileDownloadURL: (deviceId: string, fileRef: string) => string;
}

function splitList(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item !== "");
}

export default function Vault({
  refresh,
  clients,
  grants,
  policies,
  devices,
  files,
  busy,
  created,
  onStored,
  onCreateClient,
  onRevokeClient,
  onPauseClient,
  onResumeClient,
  onFetchInstructions,
  onSelfCheck,
  onFetchPreview,
  onUpdateCapabilities,
  onSaveGrant,
  onRevokeGrant,
  onSavePolicy,
  onRegisterFile,
  onDeleteFile,
  onReadFile,
  fileDownloadURL,
}: VaultProps) {
  const t = useT();
  const lang = useLang();
  const current = clients.find((c) => c.defaultConnection && !c.revoked);
  const [cleanup, setCleanup] = useState<string[]>([]);
  const [clientName, setClientName] = useState<string>("");
  const [newDiscoveryRead, setNewDiscoveryRead] = useState<boolean>(false);
  const [newOnboardingRequest, setNewOnboardingRequest] = useState<boolean>(false);
  const [grantClient, setGrantClient] = useState<string>("");
  const [grantDevice, setGrantDevice] = useState<string>("");
  const [grantActions, setGrantActions] = useState<Action[]>([]);
  const [policyDevice, setPolicyDevice] = useState<string>("");
  const [mounts, setMounts] = useState<string>("/");
  const [services, setServices] = useState<string>("");
  const [panelClient, setPanelClient] = useState<string>("");
  const [panelMode, setPanelMode] = useState<"instructions" | "selfcheck" | "preview" | "">("");
  const [instructions, setInstructions] = useState<ClientInstructions | null>(null);
  const [selfCheck, setSelfCheck] = useState<ClientSelfCheck | null>(null);
  const [preview, setPreview] = useState<ClientPreview | null>(null);
  const [panelError, setPanelError] = useState<string>("");
  const [fileDevice, setFileDevice] = useState<string>("");
  const [fileLabel, setFileLabel] = useState<string>("");
  const [allowChange, setAllowChange] = useState(false);
  const [filePath, setFilePath] = useState<string>("");
  const [fileError, setFileError] = useState<string>("");
  const [readResult, setReadResult] = useState<(FileReadResult & { deviceId: string }) | null>(null);
  const [reading, setReading] = useState(false);
  const panelSeq = useRef(0);

  const guard = async (run: () => Promise<void>) => {
    try {
      await run();
    } catch {
      /* the console already reported the refusal */
    }
  };

  const clientLabel = (id: string): string => clients.find((client) => client.id === id)?.code ?? id;
  const deviceLabel = (id: string): string => {
    const device = devices.find((item) => item.id === id);
    return device === undefined ? id : `${device.code} (${device.alias})`;
  };

  const healthAvailable = devices.some((d) => d.id === grantDevice && d.osFamily === "linux" && d.protocol === "ssh");
  // A save replaces this pair's entire grant. Never carry permissions across devices.
  const selectGrantPair = (clientId: string, deviceId: string) => {
    const saved = grants.find((g) => g.clientId === clientId && g.deviceId === deviceId && !g.revoked);
    setGrantClient(clientId);
    setGrantDevice(deviceId);
    setGrantActions(saved?.actions ?? []);
  };

  const toggleAction = (action: Action) => {
    setGrantActions((current) =>
      current.includes(action) ? current.filter((item) => item !== action) : [...current, action],
    );
  };

  const openPanel = async (clientId: string, mode: "instructions" | "selfcheck" | "preview") => {
    const seq = ++panelSeq.current;
    window.requestAnimationFrame?.(() => document.querySelector<HTMLElement>(".client-panel")?.focus());
    setPanelClient(clientId);
    setPanelMode(mode);
    setPanelError("");
    setInstructions(null);
    setSelfCheck(null);
    setPreview(null);
    try {
      if (mode === "instructions") {
        const data = await onFetchInstructions(clientId);
        if (seq === panelSeq.current) setInstructions(data);
      } else if (mode === "selfcheck") {
        const data = await onSelfCheck(clientId);
        if (seq === panelSeq.current) setSelfCheck(data);
      } else {
        const data = await onFetchPreview(clientId);
        if (seq === panelSeq.current) setPreview(data);
      }
    } catch (cause) {
      if (seq === panelSeq.current)
        setPanelError(managementError(t, cause));
    }
  };

  return (
    <div className="stack">
      <nav className="vault-nav" aria-label={t("tab.vault")}>
        {(["vault", "grant", "files", "wl"] as const).map((id) => (
          <a key={id} className="btn btn-sm" href={"#" + id}>
            {t(`${id}.title`)} ↓
          </a>
        ))}
      </nav>
      <article id="vault" tabIndex={-1} className="card">
        <div className="card-head">
          <div>
            <p className="eyebrow">
              <ShieldIcon width={12} height={12} /> {t("vault.title")}
            </p>
            <h3 className="card-title">{t("vault.title")}</h3>
            <p className="card-sub">{t("vault.sub")}</p>
          </div>
        </div>

        <MCPSetup
          key={clients.filter(c => c.defaultConnection && c.revoked).length}
          current={current}
          busy={busy}
          refresh={refresh}
          grant={(id) => {
            selectGrantPair(id, "");
          }}
        />
        <details className="mcp-manual">
          <summary>{t("mcp.manual")}</summary>
          <p className="hint">{t("mcp.separate")}</p>
          <div className="form-grid">
            <label className="field">
              <span>{t("vault.name")}</span>
              <input
                className="input"
                value={clientName}
                placeholder={t("vault.name")}
                onChange={(event) => setClientName(event.target.value)}
              />
            </label>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || created !== null || clientName.trim() === ""}
              onClick={() =>
                void guard(async () => {
                  await onCreateClient(clientName.trim(), newDiscoveryRead, newOnboardingRequest);
                  setClientName("");
                  setNewDiscoveryRead(false);
                  setNewOnboardingRequest(false);
                })
              }
            >
              {t("vault.create")}
            </button>
          </div>

          <div className="form-grid">
            <label className="check field">
              <input
                type="checkbox"
                checked={newDiscoveryRead}
                onChange={(event) => setNewDiscoveryRead(event.target.checked)}
              />
              <span>
                {t("vault.discovery")} <span className="chip">{t("vault.capabilities.defaultOff")}</span>
              </span>
              <span className="hint">{t("vault.discovery.hint")}</span>
            </label>
            <label className="check field">
              <input
                type="checkbox"
                checked={newOnboardingRequest}
                onChange={(event) => setNewOnboardingRequest(event.target.checked)}
              />
              <span>
                {t("vault.onboarding")} <span className="chip">{t("vault.capabilities.defaultOff")}</span>
              </span>
              <span className="hint">{t("vault.onboarding.hint")}</span>
            </label>
          </div>

        </details>

        {created !== null && (
          <div className="notice warn">
            <span className="notice-dot" />
            <div className="notice-body">
              <span className="notice-title">{t("vault.token.title")}</span>
              <span>{t("vault.token.body", { code: created.code })}</span>
              <pre className="code">{created.token}</pre>
              <div className="btn-row">
                <button type="button" className="btn btn-sm" onClick={onStored}>
                  {t("vault.token.stored")}
                </button>
              </div>
            </div>
          </div>
        )}

        {clients.length > 0 && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("vault.code")}</th>
                  <th>{t("vault.name")}</th>
                  <th>{t("vault.capabilities")}</th>
                  <th>{t("common.state")}</th>
                  <th>{t("vault.created")}</th>
                  <th>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {clients.map((client) => (
                  <tr key={client.id}>
                    <td data-label={t("vault.code")} className="mono">
                      {client.code}
                    </td>
                    <td data-label={t("vault.name")}>{client.defaultConnection ? t("mcp.default") : client.displayName}</td>
                    <td data-label={t("vault.capabilities")}>
                      <div className="inline-list">
                        <label className="check" title={t("vault.discovery.hint")}>
                          <input
                            type="checkbox"
                            checked={client.allowDiscoveryRead}
                            disabled={busy || client.revoked}
                            onChange={(event) =>
                              void guard(() =>
                                onUpdateCapabilities(client.id, { allowDiscoveryRead: event.target.checked }),
                              )
                            }
                          />
                          {t("vault.discovery")}
                        </label>
                        <label className="check" title={t("vault.onboarding.hint")}>
                          <input
                            type="checkbox"
                            checked={client.allowOnboardingRequest}
                            disabled={busy || client.revoked}
                            onChange={(event) =>
                              void guard(() =>
                                onUpdateCapabilities(client.id, { allowOnboardingRequest: event.target.checked }),
                              )
                            }
                          />
                          {t("vault.onboarding")}
                        </label>
                      </div>
                    </td>
                    <td data-label={t("common.state")}>
                      <span className={client.revoked || client.paused ? "chip stop" : "chip ok"}>
                        {client.revoked ? t("vault.revoked") : client.paused ? t("vault.paused") : t("vault.active")}
                      </span>
                      {client.revoked && client.revokedAt !== undefined && (
                        <span className="hint">
                          {" "}
                          {t("vault.revokedAt", { time: formatStamp(client.revokedAt, lang) })}
                        </span>
                      )}
                      {client.paused && client.pausedAt !== undefined && (
                        <span className="hint">
                          {" "}
                          {t("vault.pausedAt", { time: formatStamp(client.pausedAt, lang) })}
                        </span>
                      )}
                    </td>
                    <td data-label={t("vault.created")}>{formatStamp(client.createdAt, lang)}</td>
                    <td data-label={t("common.actions")}>
                      <div className="btn-row">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy || client.revoked}
                          onClick={() => void guard(() => openPanel(client.id, "instructions"))}
                        >
                          {t("vault.instructions")}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy || client.revoked}
                          onClick={() => void guard(() => openPanel(client.id, "selfcheck"))}
                        >
                          {t("vault.selfCheck")}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy || client.revoked}
                          onClick={() => void guard(() => openPanel(client.id, "preview"))}
                        >
                          {t("vault.preview")}
                        </button>
                        {!client.revoked && !client.paused && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy}
                            onClick={() => void guard(() => onPauseClient(client.id))}
                          >
                            {t("vault.pause")}
                          </button>
                        )}
                        {!client.revoked && client.paused && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy}
                            onClick={() => void guard(() => onResumeClient(client.id))}
                          >
                            {t("vault.resume")}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={busy || (client.revoked && !cleanup.includes(client.id))}
                          onClick={() => void guard(async () => {
                            const pending = await onRevokeClient(client.id);
                            setCleanup((prev) => [...prev.filter(id => id !== client.id), ...(pending ? [client.id] : [])]);
                            if (grantClient === client.id) setGrantClient("");
                          })}
                        >
                          {cleanup.includes(client.id) ? t("ui.retry") : t("common.revoke")}
                        </button>
                        {cleanup.includes(client.id) && <span role="alert">{t("mcp.cleanup")}</span>}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {panelMode !== "" && clients.some(c => c.id === panelClient && !c.revoked) && (
          <section className="wizard-block client-panel" tabIndex={-1}>
            <div className="section-head">
              <div>
                <p className="block-title">
                  {panelMode === "instructions"
                    ? t("vault.instructionsTitle")
                    : panelMode === "selfcheck"
                      ? t("vault.selfCheckTitle")
                      : t("vault.previewTitle")}
                </p>
                <p className="hint mono">{clientLabel(panelClient)}</p>
              </div>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => {
                  panelSeq.current++;
                  setPanelClient("");
                  setPanelMode("");
                }}
              >
                {t("common.close")}
              </button>
            </div>
            {panelError !== "" && (
              <div className="notice stop" role="alert">
                <span className="notice-dot" />
                <div className="notice-body">
                  <span>{panelError}</span>
                </div>
              </div>
            )}
            {panelMode === "instructions" && instructions !== null && (
              clients.some(c => c.id === panelClient && c.paused)
                ? <p className="hint">{t("mcp.paused")}</p>
                : <MCPConfig key={panelClient} info={instructions} />
            )}
            {panelMode === "selfcheck" && selfCheck !== null && (
              <>
                <p className="hint">
                  <span className={selfCheck.ok ? "chip ok" : "chip stop"}>
                    {selfCheck.ok ? t("vault.selfCheckOk") : t("vault.selfCheckFail")}
                  </span>{" "}
                  {!selfCheck.ok ? t("mcp.fix") : selfCheck.visibleDevices === 0 ? t("mcp.grant") : t("mcp.verify")}
                </p>
                <ul className="detail-list">
                  {selfCheck.checks.map((check) => (
                    <li className="detail-list-item" key={check.name}>
                      <span className={check.ok ? "chip ok" : "chip stop"}>
                        {check.ok ? t("common.yes") : t("common.no")}
                      </span>
                      <span>{labelFor(t, "check", check.name)}</span>
                      <span className="hint">
                        {check.name === "client_identity" && selfCheck.clientCode}
                        {check.name === "policy_version" && selfCheck.policyVersion}
                        {check.name === "secure_keyring" && !check.ok &&
                          t(check.reason === "locked" ? "detail.credential.keyring_locked" : "detail.credential.keyring_unavailable")}
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            )}
            {panelMode === "preview" && preview !== null && (
              <>
                {preview.devices.length === 0 && <p className="hint">
                  {preview.clientState === "paused" ? t("mcp.paused") : t("mcp.grant")}
                </p>}
                {preview.devices.length === 0 ? (
                  <p className="empty">{t("vault.previewEmpty")}</p>
                ) : (
                  <ul className="detail-list">
                    {preview.devices.map((device) => (
                      <li className="detail-list-item" key={device.deviceId}>
                        <span className="mono">{device.code}</span>
                        <span>{device.alias || device.label} · {device.platform || t("common.unknown")}</span>
                        {device.paused === true && <span className="chip warn">{t("detail.paused")}</span>}
                        {(device.operations ?? []).map((operation) => (
                          <span className={operation.available ? "chip ok" : "chip stop"} key={operation.action}>
                            <CodeLabel raw={operation.action} />
                            {operation.approvalRequired && <> · {t("mcp.approval")}</>}
                            {!operation.available && <> · {
                              operation.reason === "device_paused" ? t("detail.paused")
                              : operation.reason === "no_registered_files" ? t("mcp.noFiles")
                              : operation.reason === "file_unsupported" ? t("code.denied_file_unsupported")
                              : t("audit.filter.blocked")
                            }</>}
                          </span>
                        ))}
                        {!device.operations?.length && (device.actions ?? []).length > 0 && (
                          <span className="hint">
                            {device.actions.map((action) => (
                              <CodeLabel key={action} raw={action} />
                            ))}
                          </span>
                        )}
                        {(device.files ?? []).map((file) => (
                          <span className="chip" key={file.fileRef}>
                            {file.fileRef} · {file.label}
                          </span>
                        ))}
                      </li>
                    ))}
                  </ul>
                )}
              </>
            )}
          </section>
        )}
      </article>

      <article id="grant" tabIndex={-1} className="card">
        <div className="card-head">
          <div>
            <p className="eyebrow">
              <KeyIcon width={12} height={12} /> {t("grant.title")}
            </p>
            <h3 className="card-title">{t("grant.title")}</h3>
            <p className="card-sub">{t("grant.sub")}</p>
          </div>
        </div>

        <div className="form-grid">
          <label className="field">
            <span>{t("grant.client")}</span>
            <select className="select" value={grantClient} onChange={(event) => selectGrantPair(event.target.value, grantDevice)}>
              <option value="">{t("grant.choose")}</option>
              {clients.filter(c => !c.revoked).map((client) => (
                <option key={client.id} value={client.id}>
                  {client.defaultConnection ? t("mcp.default") : client.displayName} · {client.code}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>{t("grant.device")}</span>
            <select className="select" value={grantDevice} onChange={(event) => selectGrantPair(grantClient, event.target.value)}>
              <option value="">{t("grant.choose")}</option>
              {devices.map((device) => (
                <option key={device.id} value={device.id}>
                  {device.code} ({device.alias})
                </option>
              ))}
            </select>
          </label>
          <div className="field">
            <span>{t("grant.actions")}</span>
            <div className="inline-list">
              {ALL_ACTIONS.map((action) => (
                <label className="check" key={action}>
                  <input
                    type="checkbox"
                    value={action}
                    disabled={action === "system_health" && !healthAvailable}
                    checked={grantActions.includes(action)}
                    onChange={() => toggleAction(action)}
                  />
                  <CodeLabel raw={action} />
                </label>
              ))}
            </div>
            <span className="hint">{t("grant.actions.required")}</span>
            {grantDevice && (
              <span className="hint">{t(healthAvailable ? "grant.health" : "code.denied_health_unsupported")}</span>
            )}
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || !clients.some(c => c.id === grantClient && !c.revoked) || grantDevice === "" || grantActions.length === 0}
            onClick={() =>
              void guard(async () => {
                if (grantActions.length === 0) {
                  return;
                }
                await onSaveGrant(grantClient, grantDevice, grantActions);
              })
            }
          >
            {t("grant.save")}
          </button>
        </div>

        {grants.length === 0 ? (
          <p className="empty">{t("grant.empty")}</p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("grant.client")}</th>
                  <th>{t("grant.device")}</th>
                  <th>{t("grant.actions")}</th>
                  <th>{t("grant.policy")}</th>
                  <th>{t("common.state")}</th>
                  <th>{t("grant.updated")}</th>
                  <th>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {grants.map((grant) => {
                  const grantActions = grant.actions ?? [];
                  return (
                    <tr key={`${grant.clientId}:${grant.deviceId}`}>
                      <td data-label={t("grant.client")} className="mono">
                        {clientLabel(grant.clientId)}
                      </td>
                      <td data-label={t("grant.device")} className="mono">
                        {deviceLabel(grant.deviceId)}
                      </td>
                      <td data-label={t("grant.actions")}>
                        {grantActions.length === 0 ? (
                          <span className="hint">{t("common.none")}</span>
                        ) : (
                          grantActions.map((action) => (
                            <span className="tag" key={action}>
                              <CodeLabel raw={action} />
                            </span>
                          ))
                        )}
                      </td>
                      <td data-label={t("grant.policy")} className="mono">
                        {grant.policyVersion}
                      </td>
                      <td data-label={t("common.state")}>
                        <span className={grant.revoked ? "chip stop" : "chip ok"}>
                          {grant.revoked ? t("vault.revoked") : t("vault.active")}
                        </span>
                      </td>
                      <td data-label={t("grant.updated")}>{formatStamp(grant.updatedAt, lang)}</td>
                      <td data-label={t("common.actions")}>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={busy || grant.revoked}
                          onClick={() => void guard(() => onRevokeGrant(grant.clientId, grant.deviceId))}
                        >
                          {t("common.revoke")}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </article>

      <article id="files" tabIndex={-1} className="card">
        <div className="card-head">
          <div>
            <p className="eyebrow">{t("files.title")}</p>
            <h3 className="card-title">{t("files.title")}</h3>
            <p className="card-sub">{t("files.sub")}</p>
          </div>
          <div className="card-tools">
            <span className="chip">{files.length}</span>
          </div>
        </div>

        <div className="form-grid">
          <label className="field">
            <span>{t("files.device")}</span>
            <select className="select" value={fileDevice} onChange={(event) => setFileDevice(event.target.value)}>
              <option value="">{t("grant.choose")}</option>
              {devices.map((device) => (
                <option key={device.id} value={device.id}>
                  {device.code} ({device.alias})
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>{t("files.label")}</span>
            <input
              className="input"
              value={fileLabel}
              placeholder={t("files.label")}
              onChange={(event) => setFileLabel(event.target.value)}
            />
          </label>
          <label className="field">
            <span>{t("files.path")}</span>
            <input
              className="input"
              value={filePath}
              placeholder={t("files.pathPlaceholder")}
              onChange={(event) => setFilePath(event.target.value)}
            />
            <span className="hint">{t("files.pathHint")}</span>
          </label>
          <label className="check">
            <input type="checkbox" checked={allowChange} onChange={(e) => setAllowChange(e.target.checked)} />
            {t("change.opt")}
          </label>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || fileDevice === "" || filePath.trim() === ""}
            onClick={() =>
              void guard(async () => {
                setFileError("");
                try {
                  await onRegisterFile(fileDevice, filePath.trim(), fileLabel.trim(), allowChange);
                  setAllowChange(false);
                  setFilePath("");
                  setFileLabel("");
                } catch (cause) {
                  setFileError(managementError(t, cause));
                  throw cause;
                }
              })
            }
          >
            {t("files.register")}
          </button>
        </div>

        {fileError !== "" && (
          <div className="notice stop" role="alert">
            <span className="notice-dot" />
            <div className="notice-body">
              <span>{fileError}</span>
            </div>
          </div>
        )}

        {files.length === 0 ? (
          <p className="empty">{t("files.empty")}</p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("files.device")}</th>
                  <th>{t("files.ref")}</th>
                  <th>{t("files.label")}</th>
                  <th>{t("files.path")}</th>
                  <th>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {files.map((file) => {
                  const deviceId = file.deviceId ?? "";
                  return (
                    <tr key={`${deviceId}:${file.fileRef}`}>
                      <td data-label={t("files.device")} className="mono">
                        {deviceLabel(deviceId)}
                      </td>
                      <td data-label={t("files.ref")} className="mono">
                        {file.fileRef}
                      </td>
                      <td data-label={t("files.label")}>
                        {file.label}{" "}
                        {file.allowChange && (
                          <span className="chip">
                            <CodeLabel raw="config_update" />
                          </span>
                        )}
                      </td>
                      <td data-label={t("files.path")} className="mono">
                        {file.path ?? "-"}
                      </td>
                      <td data-label={t("common.actions")}>
                        <div className="btn-row">
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy || reading || deviceId === ""}
                            onClick={() =>
                              void guard(async () => {
                                setFileError("");
                                try {
                                  setReading(true);
                                  setReadResult(null);
                                  setReadResult({ ...(await onReadFile(deviceId, file.fileRef)), deviceId });
                                } catch (cause) {
                                  setFileError(managementError(t, cause));
                                } finally {
                                  setReading(false);
                                }
                              })
                            }
                          >
                            {t("files.read")}
                          </button>
                          <a
                            className="btn btn-sm"
                            href={fileDownloadURL(deviceId, file.fileRef)}
                            download="hometower-registered-file.txt"
                          >
                            {t("files.download")}
                          </a>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            disabled={busy || reading || deviceId === ""}
                            onClick={() =>
                              void guard(async () => {
                                setFileError("");
                                try {
                                  await onDeleteFile(deviceId, file.fileRef);
                                  if (
                                    readResult !== null &&
                                    readResult.deviceId === deviceId &&
                                    readResult.fileRef === file.fileRef
                                  ) {
                                    setReadResult(null);
                                  }
                                } catch (cause) {
                                  setFileError(managementError(t, cause));
                                  throw cause;
                                }
                              })
                            }
                          >
                            {t("files.delete")}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {reading && <p role="status">{t("common.loading")}</p>}
        {readResult !== null && (
          <div className="wizard-block" role="region" aria-label={t("files.readResult")}>
            <p className="block-title">
              {t("files.readResult")} · {deviceLabel(readResult.deviceId)} · {readResult.fileRef} ·{" "}
              {readResult.sizeBytes} B
            </p>
            <button className="btn btn-sm" onClick={() => setReadResult(null)}>
              {t("common.close")}
            </button>
            <pre className="code">{readResult.content}</pre>
            <p className="hint mono">{readResult.sha256}</p>
          </div>
        )}
        <Changes files={files} read={readResult} />
      </article>

      <article id="wl" tabIndex={-1} className="card">
        <div className="card-head">
          <div>
            <p className="eyebrow">{t("wl.title")}</p>
            <h3 className="card-title">{t("wl.title")}</h3>
            <p className="card-sub">{t("wl.sub")}</p>
          </div>
        </div>

        <div className="form-grid">
          <label className="field">
            <span>{t("wl.device")}</span>
            <select className="select" value={policyDevice} onChange={(event) => setPolicyDevice(event.target.value)}>
              <option value="">{t("grant.choose")}</option>
              {devices.map((device) => (
                <option key={device.id} value={device.id}>
                  {device.code} ({device.alias})
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>{t("wl.mounts")}</span>
            <input
              className="input"
              value={mounts}
              placeholder={t("wl.mounts.placeholder")}
              onChange={(event) => setMounts(event.target.value)}
            />
            <span className="hint">{t("wl.mounts.hint")}</span>
          </label>
          <label className="field">
            <span>{t("wl.services")}</span>
            <input className="input" value={services} onChange={(event) => setServices(event.target.value)} />
          </label>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || policyDevice === ""}
            onClick={() =>
              void guard(async () => {
                await onSavePolicy(policyDevice, splitList(mounts), splitList(services));
              })
            }
          >
            {t("wl.save")}
          </button>
        </div>

        {policies.length === 0 ? (
          <p className="empty">{t("wl.empty")}</p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("wl.device")}</th>
                  <th>{t("wl.mounts")}</th>
                  <th>{t("wl.services")}</th>
                  <th>{t("wl.updated")}</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((policy) => (
                  <tr key={policy.deviceId}>
                    <td data-label={t("wl.device")} className="mono">
                      {deviceLabel(policy.deviceId)}
                    </td>
                    <td data-label={t("wl.mounts")}>{(policy.allowedMounts ?? []).join(", ") || "-"}</td>
                    <td data-label={t("wl.services")}>{(policy.allowedServices ?? []).join(", ") || "-"}</td>
                    <td data-label={t("wl.updated")}>{formatStamp(policy.updatedAt, lang)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </article>
    </div>
  );
}
