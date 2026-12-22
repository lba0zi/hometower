import { Changes } from "./Changes";
import { useState } from "react";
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

const ALL_ACTIONS: Action[] = ["device_profile", "disk_usage", "service_health", "file_read", "file_download", "config_update"];

interface VaultProps {
  clients: AgentClient[];
  grants: AgentGrant[];
  policies: DevicePolicy[];
  devices: OnboardDevice[];
  files: RegisteredFile[];
  busy: boolean;
  created: { code: string; token: string } | null;
  onStored: () => void;
  onCreateClient: (name: string, allowDiscoveryRead: boolean, allowOnboardingRequest: boolean) => Promise<void>;
  onRevokeClient: (id: string) => Promise<void>;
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
  const [readResult, setReadResult] = useState<FileReadResult | null>(null);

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

  const toggleAction = (action: Action) => {
    setGrantActions((current) =>
      current.includes(action) ? current.filter((item) => item !== action) : [...current, action],
    );
  };

  const openPanel = async (clientId: string, mode: "instructions" | "selfcheck" | "preview") => {
    setPanelClient(clientId);
    setPanelMode(mode);
    setPanelError("");
    setInstructions(null);
    setSelfCheck(null);
    setPreview(null);
    try {
      if (mode === "instructions") {
        setInstructions(await onFetchInstructions(clientId));
      } else if (mode === "selfcheck") {
        setSelfCheck(await onSelfCheck(clientId));
      } else {
        setPreview(await onFetchPreview(clientId));
      }
    } catch (cause) {
      setPanelError(cause instanceof Error && cause.message !== "" ? cause.message : t("vault.panel.error"));
    }
  };

  return (
    <div className="stack">
      <article className="card">
        <div className="card-head">
          <div>
            <p className="eyebrow">
              <ShieldIcon width={12} height={12} /> {t("vault.title")}
            </p>
            <h3 className="card-title">{t("vault.title")}</h3>
            <p className="card-sub">{t("vault.sub")}</p>
          </div>
          <div className="card-tools">
            <span className="chip">
              {clients.filter((client) => !client.revoked).length} {t("vault.active")}
            </span>
          </div>
        </div>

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
            disabled={busy || clientName.trim() === ""}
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

        {clients.length === 0 ? (
          <p className="empty">{t("vault.empty")}</p>
        ) : (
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
                    <td className="mono">{client.code}</td>
                    <td>{client.displayName}</td>
                    <td>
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
                      <span className="hint">{t("vault.capabilities.defaultOff")}</span>
                    </td>
                    <td>
                      <span className={client.revoked || client.paused ? "chip stop" : "chip ok"}>
                        {client.revoked
                          ? t("vault.revoked")
                          : client.paused
                            ? t("vault.paused")
                            : t("vault.active")}
                      </span>
                      {client.revoked && client.revokedAt !== undefined && (
                        <span className="hint"> {t("vault.revokedAt", { time: formatStamp(client.revokedAt, lang) })}</span>
                      )}
                      {client.paused && client.pausedAt !== undefined && (
                        <span className="hint"> {t("vault.pausedAt", { time: formatStamp(client.pausedAt, lang) })}</span>
                      )}
                    </td>
                    <td>{formatStamp(client.createdAt, lang)}</td>
                    <td>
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
                          disabled={busy || client.revoked}
                          onClick={() => void guard(() => onRevokeClient(client.id))}
                        >
                          {t("common.revoke")}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {panelClient !== "" && panelMode !== "" && (
          <section className="wizard-block client-panel">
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
              <>
                <p className="hint">{instructions.tokenNote}</p>
                <pre className="code">{instructions.configText}</pre>
                <pre className="code">{instructions.command}</pre>
                <ol className="check-list">
                  {instructions.steps.map((step) => (
                    <li className="check-item" key={step}>
                      <span className="fact-mark">→</span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ol>
                <p className="hint">{instructions.notice}</p>
              </>
            )}
            {panelMode === "selfcheck" && selfCheck !== null && (
              <>
                <p className="hint">
                  <span className={selfCheck.ok ? "chip ok" : "chip stop"}>
                    {selfCheck.ok ? t("vault.selfCheckOk") : t("vault.selfCheckFail")}
                  </span>{" "}
                  {selfCheck.nextStep !== undefined && selfCheck.nextStep !== "" ? selfCheck.nextStep : ""}
                </p>
                <ul className="detail-list">
                  {selfCheck.checks.map((check) => (
                    <li className="detail-list-item" key={check.name}>
                      <span className={check.ok ? "chip ok" : "chip stop"}>
                        {check.ok ? t("common.yes") : t("common.no")}
                      </span>
                      <span className="mono">{check.name}</span>
                      <span className="hint">{check.detail}</span>
                    </li>
                  ))}
                </ul>
              </>
            )}
            {panelMode === "preview" && preview !== null && (
              <>
                <p className="hint">
                  {preview.nextStep !== undefined && preview.nextStep !== "" ? preview.nextStep : ""}
                </p>
                {preview.devices.length === 0 ? (
                  <p className="empty">{t("vault.previewEmpty")}</p>
                ) : (
                  <ul className="detail-list">
                    {preview.devices.map((device) => (
                      <li className="detail-list-item" key={device.deviceId}>
                        <span className="mono">{device.code}</span>
                        <span>{device.platform || t("common.unknown")}</span>
                        {device.paused === true && <span className="chip warn">{t("detail.paused")}</span>}
                        {(device.operations ?? []).map((operation) => (
                          <span className={operation.available ? "chip ok" : "chip stop"} key={operation.action}>
                            {operation.action}
                            {operation.approvalRequired ? " · approval" : ""}
                            {operation.reason !== undefined && operation.reason !== "" ? ` · ${operation.reason}` : ""}
                          </span>
                        ))}
                        {(device.actions ?? []).length > 0 && (
                          <span className="hint">{device.actions.join(", ")}</span>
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

      <article className="card">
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
            <select className="select" value={grantClient} onChange={(event) => setGrantClient(event.target.value)}>
              <option value="">{t("grant.choose")}</option>
              {clients.map((client) => (
                <option key={client.id} value={client.id}>
                  {client.code}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>{t("grant.device")}</span>
            <select className="select" value={grantDevice} onChange={(event) => setGrantDevice(event.target.value)}>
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
                    checked={grantActions.includes(action)}
                    onChange={() => toggleAction(action)}
                  />
                  {action}
                </label>
              ))}
            </div>
            <span className="hint">{t("grant.actions.required")}</span>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || grantClient === "" || grantDevice === "" || grantActions.length === 0}
            onClick={() =>
              void guard(async () => {
                if (grantActions.length === 0) {
                  return;
                }
                await onSaveGrant(grantClient, grantDevice, grantActions);
                setGrantActions([]);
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
                      <td className="mono">{clientLabel(grant.clientId)}</td>
                      <td className="mono">{deviceLabel(grant.deviceId)}</td>
                      <td>
                        {grantActions.length === 0 ? (
                          <span className="hint">{t("common.none")}</span>
                        ) : (
                          grantActions.map((action) => (
                            <span className="tag" key={action}>
                              {action}{" "}
                            </span>
                          ))
                        )}
                      </td>
                      <td className="mono">{grant.policyVersion}</td>
                      <td>
                        <span className={grant.revoked ? "chip stop" : "chip ok"}>
                          {grant.revoked ? t("vault.revoked") : t("vault.active")}
                        </span>
                      </td>
                      <td>{formatStamp(grant.updatedAt, lang)}</td>
                      <td>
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

      <article className="card">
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
          <label className="check"><input type="checkbox" checked={allowChange} onChange={e => setAllowChange(e.target.checked)} />{t("change.opt")}</label>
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
                  setFileError(cause instanceof Error ? cause.message : t("files.error"));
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
                      <td className="mono">{deviceLabel(deviceId)}</td>
                      <td className="mono">{file.fileRef}</td>
                      <td>{file.label} {file.allowChange && <span className="chip">config_update</span>}</td>
                      <td className="mono">{file.path ?? "-"}</td>
                      <td>
                        <div className="btn-row">
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy || deviceId === ""}
                            onClick={() =>
                              void guard(async () => {
                                setFileError("");
                                try {
                                  setReadResult(await onReadFile(deviceId, file.fileRef));
                                } catch (cause) {
                                  setFileError(cause instanceof Error ? cause.message : t("files.error"));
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
                            disabled={busy || deviceId === ""}
                            onClick={() =>
                              void guard(async () => {
                                setFileError("");
                                try {
                                  await onDeleteFile(deviceId, file.fileRef);
                                  if (readResult !== null && readResult.fileRef === file.fileRef) {
                                    setReadResult(null);
                                  }
                                } catch (cause) {
                                  setFileError(cause instanceof Error ? cause.message : t("files.error"));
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

        <Changes files={files} read={readResult} />
        {readResult !== null && (
          <div className="wizard-block">
            <p className="block-title">
              {t("files.readResult")} · {readResult.fileRef} · {readResult.sizeBytes} B
            </p>
            <pre className="code">{readResult.content}</pre>
            <p className="hint mono">{readResult.sha256}</p>
          </div>
        )}
      </article>

      <article className="card">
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
                    <td className="mono">{deviceLabel(policy.deviceId)}</td>
                    <td>{(policy.allowedMounts ?? []).join(", ") || "-"}</td>
                    <td>{(policy.allowedServices ?? []).join(", ") || "-"}</td>
                    <td>{formatStamp(policy.updatedAt, lang)}</td>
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
