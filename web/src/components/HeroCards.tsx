import type { ActionResult, KeyringStatus } from "../types";
import { keyringBackendLabel, useT } from "../i18n";
import { KeyIcon, LockIcon, PlayIcon, ShieldIcon, StopIcon } from "./Icons";

interface ModeCardProps {
  mode: "demo" | "local";
  networkProbing: boolean;
  sshKeysRead: boolean;
  externalModelCall: boolean;
}

export function ModeCard({ mode, networkProbing, sshKeysRead, externalModelCall }: ModeCardProps) {
  const t = useT();
  const facts: { key: string; ok: boolean; text: string }[] =
    mode === "demo"
      ? [
          { key: "demo", ok: true, text: t("fact.demoOnly") },
          { key: "probe", ok: !networkProbing, text: networkProbing ? t("fact.probing") : t("fact.noProbing") },
          { key: "ssh", ok: !sshKeysRead, text: t("fact.noSshKeys") },
          { key: "model", ok: !externalModelCall, text: t("fact.noExternalModel") },
        ]
      : [
          { key: "loopback", ok: true, text: t("fact.loopback") },
          { key: "hostkey", ok: true, text: t("fact.hostKey") },
          { key: "probe", ok: !networkProbing, text: networkProbing ? t("fact.probing") : t("fact.noProbing") },
          { key: "ssh", ok: !sshKeysRead, text: t("fact.noSshKeys") },
          { key: "model", ok: !externalModelCall, text: t("fact.noExternalModel") },
        ];
  return (
    <article className="card tight span-3">
      <div className="card-head">
        <div>
          <p className="eyebrow">{t("stat.mode.title")}</p>
          <p className="stat-value">{mode === "demo" ? t("stat.mode.demo") : t("stat.mode.local")}</p>
        </div>
        <div className="card-tools">
          <span className={mode === "demo" ? "chip warn big" : "chip ok big"}>
            {mode === "demo" ? t("stat.mode.demo") : t("stat.mode.local")}
          </span>
        </div>
      </div>
      <p className="hint">{mode === "demo" ? t("stat.mode.demoDesc") : t("stat.mode.localDesc")}</p>
      <ul className="fact-list">
        {facts.map((fact) => (
          <li className="fact" key={fact.key}>
            <span className={fact.ok ? "fact-mark" : "fact-mark no"}>{fact.ok ? "✓" : "✕"}</span>
            <span>{fact.text}</span>
          </li>
        ))}
      </ul>
    </article>
  );
}

interface KeyringCardProps {
  keyring?: KeyringStatus;
}

export function KeyringCard({ keyring }: KeyringCardProps) {
  const t = useT();
  const available = keyring?.available === true;
  const locked = keyring?.locked === true;
  const tone = keyring === undefined ? "chip" : available && !locked ? "chip ok" : locked ? "chip warn" : "chip stop";
  const value =
    keyring === undefined
      ? t("stat.keyring.unknown")
      : locked
        ? t("stat.keyring.locked")
        : available
          ? t("stat.keyring.available")
          : t("stat.keyring.unavailable");
  return (
    <article className="card tight span-3">
      <div className="card-head">
        <div>
          <p className="eyebrow">{t("stat.keyring.title")}</p>
          <p className="stat-value">{value}</p>
        </div>
        <div className="card-tools">
          <span className={tone}>
            <KeyIcon width={13} height={13} />
            {keyringBackendLabel(t, keyring?.backend)}
          </span>
        </div>
      </div>
      {keyring?.demoOnly === true && <p className="chip warn">{t("stat.keyring.demoOnly")}</p>}
      <p className="hint">{keyring?.reason ?? ""}</p>
      {keyring !== undefined && (keyring.checks ?? []).length > 0 && (
        <ul className="check-list">
          {(keyring.checks ?? []).map((check) => (
            <li className="check-item" key={check.name}>
              <span className={check.ok ? "fact-mark" : "fact-mark no"}>{check.ok ? "✓" : "✕"}</span>
              <span>
                <strong>{check.name}</strong> {check.detail}
              </span>
            </li>
          ))}
        </ul>
      )}
    </article>
  );
}

interface AuditCardProps {
  auditWritable?: boolean;
}

export function AuditCard({ auditWritable }: AuditCardProps) {
  const t = useT();
  const value =
    auditWritable === undefined
      ? t("stat.audit.unreported")
      : auditWritable
        ? t("stat.audit.writable")
        : t("stat.audit.broken");
  const tone = auditWritable === undefined ? "chip" : auditWritable ? "chip ok" : "chip stop";
  const desc =
    auditWritable === undefined ? t("stat.audit.na") : auditWritable ? t("stat.audit.ok") : t("stat.audit.bad");
  return (
    <article className={auditWritable === false ? "card tight span-3 stop-on" : "card tight span-3"}>
      <div className="card-head">
        <div>
          <p className="eyebrow">{t("stat.audit.title")}</p>
          <p className="stat-value">{value}</p>
        </div>
        <div className="card-tools">
          <span className={tone}>
            {auditWritable === false ? <LockIcon width={13} height={13} /> : <ShieldIcon width={13} height={13} />}
            {value}
          </span>
        </div>
      </div>
      <p className="hint">{desc}</p>
    </article>
  );
}

interface PolicyCardProps {
  policyVersion: string;
  deviceCount: number;
  pendingApprovals: number;
  pendingCleanups?: number;
  discoveryEnabled?: boolean;
}

export function PolicyCard({
  policyVersion,
  deviceCount,
  pendingApprovals,
  pendingCleanups,
  discoveryEnabled,
}: PolicyCardProps) {
  const t = useT();
  return (
    <article className="card tight span-3">
      <div className="card-head">
        <div>
          <p className="eyebrow">{t("stat.policy.title")}</p>
          <p className="stat-value small mono">{policyVersion === "" ? t("common.unknown") : policyVersion}</p>
        </div>
      </div>
      <div className="chip-row">
        <span className="chip">
          {t("stat.policy.devices")} {deviceCount}
        </span>
        <span className={pendingApprovals > 0 ? "chip warn" : "chip"}>
          {t("stat.policy.pending")} {pendingApprovals}
        </span>
        {pendingCleanups !== undefined && (
          <span className={pendingCleanups > 0 ? "chip stop" : "chip"}>
            {t("stat.policy.cleanups")} {pendingCleanups}
          </span>
        )}
        {discoveryEnabled !== undefined && (
          <span className={discoveryEnabled ? "chip warn" : "chip"}>
            {t("stat.policy.discovery")} {discoveryEnabled ? t("stat.policy.on") : t("stat.policy.off")}
          </span>
        )}
      </div>
    </article>
  );
}

interface EmergencyCardProps {
  engaged: boolean;
  busy: boolean;
  onEngage: () => void;
  onRelease: () => void;
  receipts: ActionResult[];
  onDismissReceipts: () => void;
}

export function EmergencyCard({
  engaged,
  busy,
  onEngage,
  onRelease,
  receipts,
  onDismissReceipts,
}: EmergencyCardProps) {
  const t = useT();
  return (
    <article className={engaged ? "card span-4 stop-on" : "card span-4"}>
      <div className="card-head">
        <div>
          <p className="eyebrow">{t("stop.title")}</p>
          <p className="card-title">{engaged ? t("stop.engaged") : t("stop.released")}</p>
        </div>
        <div className="card-tools">
          <span className={engaged ? "chip stop" : "chip ok"}>{engaged ? t("topo.stop.engaged") : t("topo.stop.released")}</span>
        </div>
      </div>

      <div className="stop-state">
        <span className="stop-glyph">{engaged ? <StopIcon /> : <PlayIcon />}</span>
        <div>
          <p className="stop-title">{engaged ? t("stop.engaged") : t("stop.released")}</p>
          <p className="stop-sub">{engaged ? t("stop.desc.engaged") : t("stop.desc.released")}</p>
        </div>
      </div>

      <div className="btn-row">
        <button type="button" className="btn btn-danger solid btn-block" disabled={busy || engaged} onClick={onEngage}>
          <StopIcon width={15} height={15} /> {busy ? t("stop.busy") : t("stop.engage")}
        </button>
        <button type="button" className="btn btn-ok btn-block" disabled={busy || !engaged} onClick={onRelease}>
          <PlayIcon width={15} height={15} /> {t("stop.release")}
        </button>
      </div>

      {receipts.length > 0 && (
        <div className="receipts">
          <div className="block-title">
            <span>{t("receipt.title")}</span>
            <button type="button" className="btn btn-sm btn-ghost" onClick={onDismissReceipts}>
              {t("receipt.dismiss")}
            </button>
          </div>
          {receipts.map((receipt, index) => (
            <div className={receipt.auditWritten ? "notice ok" : "notice stop"} key={`${receipt.policyVersion}-${index}`}>
              <span className="notice-dot" />
              <div className="notice-body">
                <span className="notice-title">
                  {t("receipt.policy")} <span className="mono">{receipt.policyVersion}</span>
                </span>
                <span className="hint">
                  {t("receipt.voided", { count: receipt.voidedApprovals })} · {t("receipt.cut", { count: receipt.cutCalls })} ·{" "}
                  {receipt.auditWritten ? t("receipt.auditOk") : t("receipt.auditFail")}
                </span>
                {receipt.auditError !== undefined && <span className="hint">{receipt.auditError}</span>}
              </div>
            </div>
          ))}
        </div>
      )}
    </article>
  );
}
