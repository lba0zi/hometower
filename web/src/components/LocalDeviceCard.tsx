import ResourceChart from "./ResourceChart";
import { RevokeDevice } from "./RevokeDevice";
import { DeviceStatus, deviceStatus } from "./DeviceStatus";
import { InspectionReadout } from "../beacon/InspectionReadout";
import { QuickInspection, type CardInspections } from "./QuickInspection";
import { CodeLabel } from "./CodeLabel";
import { useState } from "react";
import type { OnboardDevice, ProbeResult } from "../types";
import { deviceSourceLabel, osFamilyLabel, protocolLabel, useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import TrustLadder from "./TrustLadder";
import { KeyIcon } from "./Icons";

export interface DeviceActions {
  probe: (id: string) => Promise<void>;
  confirm: (id: string, algorithm: string, fingerprint: string) => Promise<void>;
  guide: (id: string) => Promise<void>;
  verify: (id: string) => Promise<void>;
  reconnect: (id: string) => Promise<void>;
  revoke: (id: string) => Promise<void>;
  markUnsupported: (id: string, reason: string) => Promise<void>;
  retryCleanup: (id: string) => Promise<void>;
  declareRemoval: (id: string, note: string) => Promise<void>;
  updateAddress: (id: string, address: string, port: number) => Promise<void>;
  details: (id: string) => Promise<void>;
}

interface LocalDeviceCardProps {
  stopped?: boolean;
  cardChecks?: CardInspections;
  device: OnboardDevice;
  busy: boolean;
  probe: ProbeResult | null;
  verifyNote: { online: boolean; message?: string } | null;
  actions: DeviceActions;
}

export default function LocalDeviceCard({ device, busy, probe, verifyNote, actions, stopped, cardChecks }: LocalDeviceCardProps) {
  const t = useT();
  const lang = useLang();
  const [reason, setReason] = useState<string>("");
  const [note, setNote] = useState<string>("");
  const [editing, setEditing] = useState<boolean>(false);
  const [address, setAddress] = useState<string>(device.address);
  const [port, setPort] = useState<string>(String(device.port));

  const active = device.adoption !== "revoked" && device.adoption !== "unsupported";
  const probeHere = probe !== null && probe.device.id === device.id && probe.device.address === device.address && probe.device.port === device.port;
  const observedDiffers =
    (device.observedFingerprint ?? "") !== "" && device.observedFingerprint !== device.hostKeyFingerprint;

  const guard = async (run: () => Promise<void>) => {
    try {
      await run();
    } catch {
      /* the console already reported the refusal */
    }
  };

  const fingerprint = (
    <div className="device-block">
      <p className="block-title">
        <KeyIcon width={13} height={13} /> {device.hostKeyFingerprint ? t("ld.bound") : t("wiz.hostKey")}
      </p>
      {device.hostKeyFingerprint !== undefined && device.hostKeyFingerprint !== "" ? (
        <div className="fingerprint">
          <span className="fingerprint-value">
            {device.hostKeyAlgorithm} {device.hostKeyFingerprint}
          </span>
          {device.hostKeyConfirmedAt !== undefined && (
            <span className="hint">{t("ld.confirmedAt", { time: formatStamp(device.hostKeyConfirmedAt, lang) })}</span>
          )}
        </div>
      ) : (
        <p className="hint">{t("ld.notBound")}</p>
      )}
      {observedDiffers && (
        <div className="notice warn">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">{t("ld.observed")}</span>
            <span className="mono">
              {device.observedAlgorithm} {device.observedFingerprint}
            </span>
            {device.observedAt !== undefined && (
              <span className="hint">{t("ld.observedAt", { time: formatStamp(device.observedAt, lang) })}</span>
            )}
          </div>
        </div>
      )}
    </div>
  );
  return (
    <article className="card device compact">
      <div className="device-head">
        <p className="device-meta mono">{device.username}@{device.address}:{device.port}</p>
      </div>

      <div className="chip-row">
        <DeviceStatus status={deviceStatus(t, device)} />
        <span className={device.protocol === "adb-tcp" ? "chip warn os" : "chip os"}>
          {device.sshProfile === "openwrt" ? "OpenWrt · Dropbear" : osFamilyLabel(t, device.osFamily)} · {protocolLabel(t, device.protocol)}
        </span>
        {device.protocol === "adb-tcp" && <span className="chip plaintext">{t("dev.adb.plaintext")}</span>}
        {(device.group ?? "") !== "" && (
          <span className="chip brand">
            {t("disc.group")}: {device.group}
          </span>
        )}
      </div>

      {device.inspectionCard && device.adoption === "managed" && device.protocol === "ssh" && (
        <div className="device-readings">
          <InspectionReadout card={device.inspectionCard} stopped={stopped || device.paused} offline={device.reachability === "offline"} />
          {cardChecks && <QuickInspection id={device.id} name={device.alias || device.code}
            card={device.inspectionCard} checks={cardChecks} stopped={stopped || device.paused} />}
          {!stopped && !device.paused && !device.inspectionCard.stopped &&
            <ResourceChart key={device.id} id={device.id} view={device.inspectionCard} />}
        </div>
      )}

      {device.sshProfile === "openwrt" && active && !device.hostKeyFingerprint && (
        <p className="hint">{t("router.setup")} {t("wiz.probeHint")}</p>
      )}

      {device.adoption === "unsupported" && (
        <div className="notice stop">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">{t("ld.unsupportedReason")}</span>
            <span>{device.unsupportedReason ?? "-"}</span>
          </div>
        </div>
      )}

      {device.reachability === "unknown" && device.adoption === "managed" && device.protocol === "ssh" && !stopped && !device.paused && (
        <p className="hint">{t("link.uncertain")}</p>
      )}
      {device.reachability === "offline" && (
        <div className="notice warn">
          <span className="notice-dot" />
          <div className="notice-body">
            <span>{t("ld.offline")}</span>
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
          </div>
        </div>
      )}

      {!device.remoteCleanupPending && device.adoption === "revoked" && device.cleanupVerification !== undefined && (
        <div className={device.cleanupVerification === "remote_verified" ? "notice ok" : "notice warn"}>
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">
              <CodeLabel kind="cleanup" raw={device.cleanupVerification} />
            </span>
            <span>
              {device.cleanupVerification === "remote_verified"
                ? t("ld.cleanupVerified")
                : device.cleanupVerification === "operator_declared"
                  ? t("ld.cleanupDeclared")
                  : null}
            </span>
          </div>
        </div>
      )}

      {(observedDiffers || probeHere) && fingerprint}
      {probeHere && probe !== null && (
        <div className="fingerprint">
          <span className="block-title">{t("wiz.probeTitle")}</span>
          <span className="fingerprint-value">
            {probe.algorithm} {probe.fingerprint}
          </span>
          <span className="hint">{t("wiz.probeAt", { time: formatStamp(probe.observedAt, lang) })}</span>
          <span className="hint">{t("wiz.probeHint")}</span>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={busy}
            onClick={() => void guard(() => actions.confirm(device.id, probe.algorithm, probe.fingerprint))}
          >
            {t("ld.confirm")}
          </button>
        </div>
      )}

      {verifyNote !== null && (
        <div className={verifyNote.online ? "notice ok" : "notice warn"}>
          <span className="notice-dot" />
          <div className="notice-body">
            <span>{verifyNote.online ? t("ld.verify.online") : t("ld.verify.offline")}</span>
            {verifyNote.message !== undefined && verifyNote.message !== "" && (
              <span className="hint">{verifyNote.message}</span>
            )}
          </div>
        </div>
      )}

      {device.credentialStatus === "missing" && (
        <div className="notice stop">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">{t("detail.credential.missing")}</span>
            <span>{t("detail.credential.missingHint")}</span>
          </div>
        </div>
      )}

      <div className="btn-row">
        <button
          type="button"
          className="btn btn-sm btn-primary"
          disabled={busy}
          onClick={() => void guard(() => actions.details(device.id))}
        >
          {t("detail.open")}
        </button>
        {((device.protocol === "ssh" && device.adoption === "pending_verify") || !!device.publicKey) && (
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy}
            onClick={() => void guard(() => actions.guide(device.id))}
          >
            {t("ld.guide")}
          </button>
        )}
        {active && !device.hostKeyFingerprint && (
          <button className="btn btn-sm" disabled={busy} onClick={() => void guard(() => actions.probe(device.id))}>
            {t("ld.probe")}
          </button>
        )}
      </div>
      <details className="deck">
        <summary>{t("ui.more")}</summary>
        <div className="stack">
          <span className="hint">{deviceSourceLabel(t, device.source)}</span>
          <TrustLadder device={device} />
          {!observedDiffers && !probeHere && fingerprint}
          <div className="btn-row">
            {active && device.hostKeyFingerprint && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={() => void guard(() => actions.probe(device.id))}
              >
                {t("ld.probe")}
              </button>
            )}
            {(device.adoption === "pairable" || device.adoption === "managed") && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={() => void guard(() => actions.verify(device.id))}
              >
                {t("ld.verify")}
              </button>
            )}
            {device.adoption === "managed" && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={() => void guard(() => actions.reconnect(device.id))}
              >
                {t("ld.reconnect")}
              </button>
            )}
            {active && (
              <RevokeDevice device={device} busy={busy} revoke={actions.revoke} />
            )}
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setEditing(!editing)}>
              {t("ld.editAddress")}
            </button>
          </div>

          {editing && (
            <div className="form-grid">
              <label className="field">
                <span>{t("reg.address")}</span>
                <input className="input" value={address} onChange={(event) => setAddress(event.target.value)} />
              </label>
              <label className="field">
                <span>{t("reg.port")}</span>
                <input
                  inputMode="numeric"
                  className="input"
                  value={port}
                  onChange={(event) => setPort(event.target.value)}
                />
              </label>
              <button
                type="button"
                className="btn btn-sm"
                disabled={
                  busy ||
                  address.trim() === "" ||
                  (port.trim() === ""
                    ? device.protocol === "adb-tls"
                    : !Number.isInteger(Number(port)) || Number(port) < 1 || Number(port) > 65535)
                }
                onClick={() =>
                  void guard(async () => {
                    const fallbackPort = device.protocol === "adb-tcp" ? 5555 : device.protocol === "adb-tls" ? 0 : 22;
                    await actions.updateAddress(device.id, address.trim(), Number(port) || fallbackPort);
                    setEditing(false);
                  })
                }
              >
                {t("ld.saveAddress")}
              </button>
            </div>
          )}

          {active && (
            <div className="form-grid">
              <label className="field">
                <span>{t("disc.reason")}</span>
                <input
                  className="input"
                  value={reason}
                  placeholder={t("disc.reason")}
                  onChange={(event) => setReason(event.target.value)}
                />
              </label>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy || reason.trim() === ""}
                onClick={() =>
                  void guard(async () => {
                    await actions.markUnsupported(device.id, reason.trim());
                    setReason("");
                  })
                }
              >
                {t("ld.markUnsupported")}
              </button>
            </div>
          )}

          <dl className="kv">
            <dt>{t("ld.keyRef")}</dt>
            <dd className="mono">{device.keyRef ?? "-"}</dd>
            <dt>{t("ld.key")}</dt>
            <dd className="mono">
              {device.publicKey !== undefined && device.publicKey !== "" ? device.publicKey : "-"}
            </dd>
            {device.keyComment !== undefined && device.keyComment !== "" && (
              <>
                <dt>{t("wiz.keyComment")}</dt>
                <dd className="mono">{device.keyComment}</dd>
              </>
            )}
            <dt>{t("ld.created")}</dt>
            <dd>{formatStamp(device.createdAt, lang)}</dd>
            <dt>{t("ld.updated")}</dt>
            <dd>{formatStamp(device.updatedAt, lang)}</dd>
            {device.lastSeen !== undefined && (
              <>
                <dt>{t("ld.lastSeen")}</dt>
                <dd>{formatStamp(device.lastSeen, lang)}</dd>
              </>
            )}
          </dl>
        </div>
      </details>
      {device.adoption === "revoked" && device.remoteCleanupPending && (
        <div className="form-grid">
          <label className="field">
            <span>{t("ld.cleanupNoteInput")}</span>
            <input
              className="input"
              value={note}
              placeholder={t("ld.cleanupNoteInput")}
              onChange={(event) => setNote(event.target.value)}
            />
          </label>
          <div className="btn-row">
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={() => void guard(() => actions.retryCleanup(device.id))}
            >
              {t("ld.retryCleanup")}
            </button>
            <button
              type="button"
              className="btn btn-sm btn-danger"
              disabled={busy || note.trim() === ""}
              onClick={() =>
                void guard(async () => {
                  await actions.declareRemoval(device.id, note.trim());
                  setNote("");
                })
              }
            >
              {t("ld.declareRemoval")}
            </button>
          </div>
        </div>
      )}
    </article>
  );
}
