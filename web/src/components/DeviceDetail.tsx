import {MonitorPanel} from "./Watch";
import ResourceChart from "./ResourceChart";
import { RevokeDevice } from "./RevokeDevice";
import { GrantState, GrantSummary } from "./ReadAccess";
import { failureMessage, routerNextStep } from "./RouterGuide";
import { CodeLabel, Identifiers, labelFor } from "./CodeLabel";
import { PlatformPicker, type ChangePlatform } from "./SSHSetup";
import { useState } from "react";
import type { AgentClient, DevicePolicy, DeviceDetail as DeviceDetailData, OnboardDevice } from "../types";
import { osFamilyLabel, protocolLabel, useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import TrustLadder from "./TrustLadder";
import InspectionPanel from "./InspectionPanel";
import Services from "./Services";
import PlatformReads from "./PlatformReads";
import Monitor from "./Monitor";
import SFTP from "./SFTP";
import WebTerminal from "./WebTerminal";
import Commands from "./Commands";

import { RootPasswordStatus } from "./RootPasswordStatus";

interface DeviceDetailProps {
  onPlatform?: ChangePlatform;
  onInspect: (run: () => Promise<unknown>) => Promise<void>;
  onForgetPassword: (id: string) => Promise<void>;
  detail: DeviceDetailData;
  policy?: DevicePolicy;
  clients: AgentClient[];
  busy: boolean;
  feedback?: { online: boolean; message?: string };
  onClose: () => void;
  onWizard: (id: string) => Promise<void>;
  onUpdateMetadata: (id: string, alias: string, group: string) => Promise<void>;
  onPause: (id: string, reason: string) => Promise<void>;
  onResume: (id: string) => Promise<void>;
  onRetest: (id: string) => Promise<void>;
  onRevoke: (id: string) => Promise<void>;
  onRemove: (id: string) => Promise<void>;
  onRetryCleanup: (id: string) => Promise<void>;
  onDeclareRemoval: (id: string, note: string) => Promise<void>;
  onRevokeGrant: (clientId: string, deviceId: string) => Promise<void>;
  onOpenVault: () => void;
}

function credentialTone(status: string | undefined): string {
  switch (status) {
    case "stored":
      return "chip ok";
    case "none":
    case "revoked":
      return "chip";
    default:
      return "chip stop";
  }
}

function canRemove(device: OnboardDevice): boolean {
  if (device.adoption === "revoked") {
    return !device.remoteCleanupPending;
  }
  if (device.adoption === "pending_verify" || device.adoption === "unsupported") {
    return !device.keyRef && !device.publicKey && !device.hostKeyFingerprint;
  }
  return false;
}

export default function DeviceDetail({
  detail,
  policy,
  clients,
  busy,
  feedback,
  onClose,
  onWizard,
  onForgetPassword,
  onPlatform,
  onInspect,
  onUpdateMetadata,
  onPause,
  onResume,
  onRetest,
  onRevoke,
  onRemove,
  onRetryCleanup,
  onDeclareRemoval,
  onRevokeGrant,
  onOpenVault,
}: DeviceDetailProps) {
  const t = useT();
  const lang = useLang();
  const { device } = detail;
  const [alias, setAlias] = useState<string>(device.alias);
  const [group, setGroup] = useState<string>(device.group ?? "");
  const [pauseReason, setPauseReason] = useState<string>("");
  const [cleanupNote, setCleanupNote] = useState<string>("");
  const [confirmRemove, setConfirmRemove] = useState<boolean>(false);

  const guard = async (run: () => Promise<void>) => {
    try {
      await run();
    } catch {
      /* the console already reported the refusal */
    }
  };

  const clientLabel = (clientId: string): string => {
    const client = clients.find((item) => item.id === clientId);
    if (client === undefined) {
      return clientId;
    }
    return client.displayName !== "" ? `${client.displayName} · ${client.code}` : client.code;
  };

  return (
    <article className="card detail-card">
      <div className="card-head">
        <div>
          <p className="eyebrow">{t("detail.title")}</p>
          <h3 className="card-title">{device.alias}</h3>
          <p className="card-sub mono">
            {device.code} · {device.username}@{device.address}:{device.port}
          </p>
        </div>
        <div className="card-tools">
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose}>
            {t("common.close")}
          </button>
        </div>
      </div>

      <div className="chip-row">
        <span
          className={
            device.reachability === "online" ? "chip ok" : device.reachability === "offline" ? "chip stop" : "chip"
          }
        >
          {device.reachability === "online"
            ? t("dev.online")
            : device.reachability === "offline"
              ? t("dev.offline")
              : t("dev.unknownReach")}
        </span>
        <span
          className={
            device.adoption === "managed"
              ? "chip ok"
              : device.adoption === "revoked" || device.adoption === "unsupported"
                ? "chip stop"
                : "chip warn"
          }
        >
          {labelFor(t, "adoption", device.adoption)}
        </span>
        <span className={credentialTone(detail.credentialStatus)}>
          {t("detail.credential")}: {labelFor(t, "credential", detail.credentialStatus)}
        </span>
        <span className="chip os">
          {osFamilyLabel(t, device.osFamily)} · {protocolLabel(t, device.protocol)}
        </span>
        {device.paused === true && <span className="chip warn">{t("detail.paused")}</span>}
        {(device.group ?? "") !== "" && (
          <span className="chip brand">
            {t("disc.group")}: {device.group}
          </span>
        )}
      </div>

      <TrustLadder device={device} />
      {feedback && (
        <p className={feedback.online ? "notice ok" : "notice warn"} role="status">
          {feedback.online ? t("ld.verify.online") : t("ld.verify.offline")} {feedback.message}
        </p>
      )}

      {device.paused === true && (
        <div className="notice warn">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">{t("detail.paused")}</span>
            <span>{t("detail.pausedHint")}</span>
          </div>
        </div>
      )}

      {detail.credentialStatus === "missing" && (
        <div className="notice stop">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">{t("detail.credential.missing")}</span>
            <span>{t("detail.credential.missingHint")}</span>
          </div>
        </div>
      )}

      {device.remoteCleanupPending && (
        <div className="notice stop">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">{t("dev.grant.cleanup")}</span>
            <span>{t("ld.cleanupPending")}</span>
            {device.cleanupNote !== undefined && device.cleanupNote !== "" && (
              <span className="hint">
                {t("ld.cleanupNote")}: {device.cleanupNote}
              </span>
            )}
            <div className="form-grid">
              <label className="field">
                <span>{t("ld.cleanupNoteInput")}</span>
                <input
                  className="input"
                  value={cleanupNote}
                  placeholder={t("ld.cleanupNoteInput")}
                  onChange={(event) => setCleanupNote(event.target.value)}
                />
              </label>
              <div className="btn-row">
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy}
                  onClick={() => void guard(() => onRetryCleanup(device.id))}
                >
                  {t("ld.retryCleanup")}
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  disabled={busy || cleanupNote.trim() === ""}
                  onClick={() =>
                    void guard(async () => {
                      await onDeclareRemoval(device.id, cleanupNote.trim());
                      setCleanupNote("");
                    })
                  }
                >
                  {t("ld.declareRemoval")}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {device.lastFailure !== undefined && (
        <div className="notice stop" role="alert">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">
              {t("detail.failure")} · <CodeLabel kind="result" raw={device.lastFailure.code} />
            </span>
            <span>{failureMessage(t, device.lastFailure)}</span>
            <span className="hint">
              {t("detail.nextStep")}: {routerNextStep(t, device.sshProfile, device.lastFailure.code, device.lastFailure.nextStep)}
            </span>
          </div>
        </div>
      )}

      {device.adoption === "managed" && !device.paused && !detail.inspection?.stopped &&
        ((device.osFamily === "android" && device.protocol === "adb-tls") ||
          (device.osFamily !== "android" && (!device.protocol || device.protocol === "ssh"))) &&
        <PlatformReads key={JSON.stringify([device.id, device.osFamily, device.address, device.port, device.username, device.hostKeyFingerprint, device.updatedAt])}
          device={device} version={detail.inspection?.version} names={policy?.allowedServices ?? []} busy={busy || !!detail.inspection?.running} act={onInspect} />}
      {detail.inspection && !detail.inspection.stopped && <ResourceChart key={device.id} id={device.id} view={detail.inspection} />}
      {detail.inspection?.alerts && !detail.inspection.stopped && <MonitorPanel key={"alerts:"+device.id+":"+detail.inspection.version+":"+detail.inspection.alerts.revision} id={device.id} version={detail.inspection.version} alerts={detail.inspection.alerts} busy={busy||detail.inspection.running} act={onInspect}/>}
      {detail.inspection && !detail.inspection.stopped && device.osFamily === "linux" && <Services key={device.id + ":" + detail.inspection.version}
        device={device} names={policy?.allowedServices ?? []} observations={detail.inspection.observations} version={detail.inspection.version} busy={busy || detail.inspection.running} act={onInspect} />}
      {detail.inspection && !detail.inspection.stopped && !device.paused && device.osFamily === "linux" && <Monitor key={"monitor:" + device.id + ":" + detail.inspection.version} device={device} version={detail.inspection.version} busy={busy || detail.inspection.running} act={onInspect} />}
      {detail.inspection && !detail.inspection.stopped && !device.paused && device.osFamily === "linux" && <WebTerminal key={"pty:" + device.id + ":" + detail.inspection.version} device={device} version={detail.inspection.version} busy={busy} />}
      {detail.inspection && !detail.inspection.stopped && !device.paused && device.osFamily === "linux" && <Commands key={"cmd:" + device.id + ":" + detail.inspection.version} device={device} version={detail.inspection.version} busy={busy} />}
      {detail.inspection && !detail.inspection.stopped && !device.paused && device.osFamily === "linux" && <SFTP key={"sftp:" + device.id + ":" + detail.inspection.version} device={device} version={detail.inspection.version} busy={busy || detail.inspection.running} act={onInspect} />}
      {detail.inspection && <InspectionPanel key={device.id + detail.inspection.version} device={device}
        view={detail.inspection} policy={policy} busy={busy} act={onInspect} />}

      <div className="detail-grid">
        <section className="wizard-block">
          <p className="block-title">{t("detail.metadata")}</p>
          <PlatformPicker key={device.id + device.osFamily} guide={detail.wizard} busy={busy} onChange={onPlatform} />
          <div className="form-grid">
            <label className="field">
              <span>{t("reg.alias")}</span>
              <input className="input" value={alias} onChange={(event) => setAlias(event.target.value)} />
            </label>
            <label className="field">
              <span>{t("disc.group")}</span>
              <input className="input" value={group} onChange={(event) => setGroup(event.target.value)} />
            </label>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={busy || alias.trim() === ""}
              onClick={() => void guard(() => onUpdateMetadata(device.id, alias.trim(), group.trim()))}
            >
              {t("detail.save")}
            </button>
          </div>
        </section>

        <section className="wizard-block">
          <p className="block-title">{t("detail.credential")}</p>
          <RootPasswordStatus wizard={detail.wizard} busy={busy} onForget={onForgetPassword} />
          <dl className="kv">
            <dt>{t("detail.credential")}</dt>
            <dd>{labelFor(t, "credential", detail.credentialStatus)}</dd>
            {device.hostKeyFingerprint && (
              <>
                <dt>{t("wiz.hostKey")}</dt>
                <dd className="fingerprint-value">
                  {device.hostKeyAlgorithm} {device.hostKeyFingerprint}
                </dd>
              </>
            )}
            <dt>{t("detail.entryModes")}</dt>
            <dd>
              {(detail.wizard.entryModes ?? []).map((mode) => (
                <span className="chip" key={mode}>
                  {mode === "manual" ? t("detail.entry.manual") : t("detail.entry.agent")}
                </span>
              ))}
            </dd>
            <dt>{t("ld.lastSeen")}</dt>
            <dd>{formatStamp(device.lastSeen, lang)}</dd>
            <dt>{t("ld.updated")}</dt>
            <dd>{formatStamp(device.updatedAt, lang)}</dd>
          </dl>
        </section>
      </div>

      <div className="btn-row">
        <button
          type="button"
          className="btn btn-sm btn-primary"
          disabled={busy}
          onClick={() => void guard(() => onWizard(device.id))}
        >
          {t("ld.guide")}
        </button>
        <button
          type="button"
          className="btn btn-sm"
          disabled={busy || device.paused === true}
          onClick={() => void guard(() => onRetest(device.id))}
        >
          {t("detail.retest")}
        </button>
        {device.adoption !== "revoked" &&
          device.adoption !== "unsupported" &&
          (device.paused === true ? (
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={() => void guard(() => onResume(device.id))}
            >
              {t("detail.resume")}
            </button>
          ) : (
            <>
              <input
                className="input detail-inline-input"
                value={pauseReason}
                placeholder={t("detail.pause.reason")}
                aria-label={t("detail.pause.reason")}
                onChange={(event) => setPauseReason(event.target.value)}
              />
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={() =>
                  void guard(async () => {
                    await onPause(device.id, pauseReason.trim());
                    setPauseReason("");
                  })
                }
              >
                {t("detail.pause")}
              </button>
            </>
          ))}
        {device.adoption !== "revoked" && device.adoption !== "unsupported" && (
          <RevokeDevice device={device} busy={busy} revoke={onRevoke} />
        )}
        {canRemove(device) && !confirmRemove && (
          <button
            type="button"
            className="btn btn-sm btn-danger"
            disabled={busy}
            onClick={() => setConfirmRemove(true)}
          >
            {t("detail.remove")}
          </button>
        )}
        {canRemove(device) && confirmRemove && (
          <>
            <button
              type="button"
              className="btn btn-sm btn-danger"
              disabled={busy}
              onClick={() =>
                void guard(async () => {
                  await onRemove(device.id);
                  setConfirmRemove(false);
                  onClose();
                })
              }
            >
              {t("detail.remove.confirm")}
            </button>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setConfirmRemove(false)}>
              {t("common.cancel")}
            </button>
          </>
        )}
      </div>

      <section className="wizard-block">
        <div className="section-head">
          <div>
            <p className="block-title">{t("detail.authorization")}</p>
            <p className="hint">{labelFor(t, "authorization", detail.authorizationState)}</p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onOpenVault}>
            {t("detail.authorization.manage")}
          </button>
        </div>
        {detail.grants.length > 0 && (
          <ul className="detail-list">
            {detail.grants.map((grant) => (
              <li className="detail-list-item" key={grant.clientId}>
                <span>{clientLabel(grant.clientId)}</span>
                <span className="chip-row">
                  <GrantSummary grant={grant} policy={policy} />
                </span>
                <GrantState grant={grant} policy={policy} />
                {grant.revoked && grant.revokedAt !== undefined && grant.revokedAt !== "" && (
                  <span className="hint">{t("vault.revokedAt", { time: formatStamp(grant.revokedAt, lang) })}</span>
                )}
                {!grant.revoked && (
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    disabled={busy}
                    onClick={() => void guard(() => onRevokeGrant(grant.clientId, device.id))}
                  >
                    {t("detail.authorization.revoke")}
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="wizard-block">
        <p className="block-title">{t("detail.history")}</p>
        {detail.events.length === 0 ? (
          <p className="empty">{t("detail.history.empty")}</p>
        ) : (
          <ul className="detail-list">
            {detail.events.map((event) => (
              <li className="detail-list-item" key={event.id}>
                <span>{formatStamp(event.time, lang)}</span>
                <span>{labelFor(t, "action", event.action)}</span>
                <span className={event.decision === "denied" || event.decision === "blocked" ? "chip stop" : "chip"}>
                  {labelFor(t, "decision", event.decision)}
                </span>
                <span>{labelFor(t, "result", event.resultCode)}</span>
                <Identifiers values={[event.action, event.decision, event.resultCode]} />
                {event.requestId !== undefined && event.requestId !== "" && (
                  <span className="hint mono">{event.requestId}</span>
                )}
                {event.note !== undefined && event.note !== "" && <span className="hint">{event.note}</span>}
              </li>
            ))}
          </ul>
        )}
      </section>
    </article>
  );
}
