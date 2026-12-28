import { CodeLabel, labelFor } from "./CodeLabel";
import type { Approval } from "../types";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import { ClockIcon, ShieldIcon } from "./Icons";

interface ApprovalCardsProps {
  approvals: Approval[];
  busy: boolean;
  onDecide: (requestId: string, approve: boolean) => void;
  emptyText?: string;
}

function decisionTone(decision: Approval["decision"]): string {
  switch (decision) {
    case "approved":
      return "chip ok";
    case "denied":
      return "chip stop";
    case "canceled":
      return "chip";
    default:
      return "chip warn";
  }
}

export function needsDecision(approval: Approval): boolean {
  return approval.decision === "pending";
}

function isOpen(approval: Approval): boolean {
  return needsDecision(approval) || (approval.decision === "approved" && approval.consumedAt === undefined);
}

export default function ApprovalCards({ approvals, busy, onDecide, emptyText }: ApprovalCardsProps) {
  const t = useT();
  const lang = useLang();
  const list = approvals ?? [];
  const open = list.filter(isOpen).sort((a, b) => Number(needsDecision(b)) - Number(needsDecision(a)));
  const settled = list.filter((approval) => !isOpen(approval));

  if (open.length === 0 && settled.length === 0) {
    return <p className="empty">{emptyText ?? t("appr.empty")}</p>;
  }

  return (
    <>
      {open.length === 0 ? (
        <p className="empty">{emptyText ?? t("appr.empty")}</p>
      ) : (
        <div className="approval-grid">
          {open.map((approval) => (
            <article
              className={needsDecision(approval) ? "card approval" : "card approval waiting"}
              key={approval.requestId}
            >
              <div className="card-head">
                <div>
                  <p className="eyebrow">{t("appr.request")}</p>
                  <p className="approval-id">{approval.requestId}</p>
                </div>
                <div className="card-tools">
                  <span className={decisionTone(approval.decision)} title={approval.decision}>
                    {approval.decision === "approved"
                      ? t("appr.approvedWaiting")
                      : labelFor(t, "decision", approval.decision)}
                  </span>
                </div>
              </div>

              <div className="binding">
                <div className="binding-cell">
                  <span className="binding-key">{t("appr.client")}</span>
                  <span className="binding-val mono">{approval.client}</span>
                </div>
                <div className="binding-cell">
                  <span className="binding-key">{t("appr.device")}</span>
                  <span className="binding-val mono">{approval.deviceId}</span>
                </div>
                <div className="binding-cell">
                  <span className="binding-key">{t("appr.action")}</span>
                  <span className="binding-val">
                    <CodeLabel raw={approval.action} />
                  </span>
                </div>
                <div className="binding-cell">
                  <span className="binding-key">{t("appr.policy")}</span>
                  <span className="binding-val mono">{approval.policyVersion}</span>
                </div>
              </div>

              <div>
                <p className="binding-key">{t("appr.args")}</p>
                {approval.action === "command_run" ? <div className="cmd-review"><strong>{approval.commandTarget}</strong><pre>{approval.commandPreview || t("svc.changed")}</pre>{t("cmd.share")}</div> : <p className="args">{approval.normalizedArgs}</p>}
              </div>

              <div className="chip-row">
                <span className="chip">
                  <ClockIcon width={12} height={12} /> {t("appr.created")} {formatStamp(approval.createdAt, lang)}
                </span>
                <span className="chip warn">
                  {t("appr.expires")} {formatStamp(approval.expiresAt, lang)}
                </span>
                <span className="chip">
                  <ShieldIcon width={12} height={12} />{" "}
                  {approval.singleUse ? t("appr.singleUse") : t("appr.reusable")}
                </span>
              </div>

              {needsDecision(approval) && (
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy || (approval.action === "command_run" && !approval.commandPreview) || !(Date.parse(approval.expiresAt) > Date.now())}
                    onClick={() => onDecide(approval.requestId, true)}
                  >
                    {t("appr.approve")}
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={busy}
                    onClick={() => onDecide(approval.requestId, false)}
                  >
                    {t("appr.deny")}
                  </button>
                </div>
              )}
            </article>
          ))}
        </div>
      )}

      {settled.length > 0 && (
        <div className="section">
          <div className="section-head">
            <h3 className="section-title">{t("appr.settled")}</h3>
          </div>
          <div className="approval-grid">
            {settled
              .slice(-12)
              .reverse()
              .map((approval) => (
                <article className="card approval settled" key={approval.requestId}>
                  <div className="card-head">
                    <div>
                      <p className="eyebrow">{t("appr.request")}</p>
                      <p className="approval-id">{approval.requestId}</p>
                    </div>
                    <div className="card-tools">
                      <span className={decisionTone(approval.decision)} title={approval.decision}>
                        {labelFor(t, "decision", approval.decision)}
                      </span>
                    </div>
                  </div>
                  <div className="binding">
                    <div className="binding-cell">
                      <span className="binding-key">{t("appr.client")}</span>
                      <span className="binding-val mono">{approval.client}</span>
                    </div>
                    <div className="binding-cell">
                      <span className="binding-key">{t("appr.device")}</span>
                      <span className="binding-val mono">{approval.deviceId}</span>
                    </div>
                    <div className="binding-cell">
                      <span className="binding-key">{t("appr.action")}</span>
                      <span className="binding-val">
                        <CodeLabel raw={approval.action} />
                      </span>
                    </div>
                  </div>
                  <p className="args">{approval.normalizedArgs}</p>
                  <div className="chip-row">
                    {approval.decidedAt !== undefined && (
                      <span className="chip">
                        {t("appr.decidedAt", { time: formatStamp(approval.decidedAt, lang) })}
                      </span>
                    )}
                    {approval.consumedAt !== undefined && (
                      <span className="chip ok">
                        {t("appr.consumedAt", { time: formatStamp(approval.consumedAt, lang) })}
                      </span>
                    )}
                    {approval.canceledAt !== undefined && (
                      <span className="chip">
                        {t("appr.canceledAt", { time: formatStamp(approval.canceledAt, lang) })}
                      </span>
                    )}
                    <span className="chip mono">{approval.policyVersion}</span>
                  </div>
                </article>
              ))}
          </div>
        </div>
      )}
    </>
  );
}
