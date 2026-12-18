import { useState } from "react";
import type { Action, AgentClient, AgentGrant, DevicePolicy, OnboardDevice } from "../types";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import { KeyIcon, ShieldIcon } from "./Icons";

const ALL_ACTIONS: Action[] = ["device_profile", "disk_usage", "service_health"];

interface VaultProps {
  clients: AgentClient[];
  grants: AgentGrant[];
  policies: DevicePolicy[];
  devices: OnboardDevice[];
  busy: boolean;
  created: { code: string; token: string } | null;
  onStored: () => void;
  onCreateClient: (name: string, allowDiscoveryRead: boolean, allowOnboardingRequest: boolean) => Promise<void>;
  onRevokeClient: (id: string) => Promise<void>;
  onUpdateCapabilities: (
    id: string,
    next: { allowDiscoveryRead?: boolean; allowOnboardingRequest?: boolean },
  ) => Promise<void>;
  onSaveGrant: (clientId: string, deviceId: string, actions: Action[]) => Promise<void>;
  onRevokeGrant: (clientId: string, deviceId: string) => Promise<void>;
  onSavePolicy: (deviceId: string, mounts: string[], services: string[]) => Promise<void>;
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
  busy,
  created,
  onStored,
  onCreateClient,
  onRevokeClient,
  onUpdateCapabilities,
  onSaveGrant,
  onRevokeGrant,
  onSavePolicy,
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
                      <span className={client.revoked ? "chip stop" : "chip ok"}>
                        {client.revoked ? t("vault.revoked") : t("vault.active")}
                      </span>
                      {client.revoked && client.revokedAt !== undefined && (
                        <span className="hint"> {t("vault.revokedAt", { time: formatStamp(client.revokedAt, lang) })}</span>
                      )}
                    </td>
                    <td>{formatStamp(client.createdAt, lang)}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        disabled={busy || client.revoked}
                        onClick={() => void guard(() => onRevokeClient(client.id))}
                      >
                        {t("common.revoke")}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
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
