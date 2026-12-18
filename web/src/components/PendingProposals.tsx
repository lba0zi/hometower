import { useEffect, useState } from "react";
import type { DiscoveryLead, OnboardingProposal } from "../types";
import { osFamilyLabel, protocolLabel, useT } from "../i18n";

interface ProposalsProps {
  proposals: OnboardingProposal[];
  leads: DiscoveryLead[];
  busy: boolean;
  onApprove: (id: string, alias: string, username: string) => Promise<void>;
  onReject: (id: string) => Promise<void>;
}

function formatRemaining(ms: number): string {
  if (ms <= 0) {
    return "00:00";
  }
  const total = Math.floor(ms / 1000);
  const minutes = Math.floor(total / 60);
  const seconds = total % 60;
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

/** PendingProposals surfaces agent onboarding proposals that need an
 *  explicit local-console decision before any device is registered. */
export default function PendingProposals({
  proposals,
  leads,
  busy,
  onApprove,
  onReject,
}: ProposalsProps) {
  const t = useT();
  const [now, setNow] = useState<number>(() => Date.now());
  const [aliasEdits, setAliasEdits] = useState<Record<string, string>>({});
  const [usernameEdits, setUsernameEdits] = useState<Record<string, string>>({});

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  if (proposals.length === 0) {
    return null;
  }

  const leadFor = (leadId: string): DiscoveryLead | undefined => leads.find((lead) => lead.id === leadId);

  return (
    <article className="card stop-on">
      <div className="card-head">
        <div>
          <p className="eyebrow">{t("prop.eyebrow")}</p>
          <h3 className="card-title">{t("prop.title")}</h3>
          <p className="card-sub">{t("prop.sub")}</p>
        </div>
        <div className="card-tools">
          <span className="chip warn">
            {t("prop.pendingCount", { count: proposals.length })}
          </span>
        </div>
      </div>

      <div className="stack">
        {proposals.map((proposal) => {
          const lead = leadFor(proposal.leadId);
          const remaining = new Date(proposal.expiresAt).getTime() - now;
          const expired = Number.isFinite(remaining) && remaining <= 0;
          const alias = aliasEdits[proposal.id] ?? proposal.suggestedAlias ?? "";
          const username = usernameEdits[proposal.id] ?? proposal.suggestedUsername ?? "";
          const address = lead !== undefined
            ? lead.port > 0
              ? `${lead.address}:${lead.port}`
              : lead.address
            : "-";
          return (
            <section className="wizard-block" key={proposal.id}>
              <div className="card-head">
                <div>
                  <p className="eyebrow">{proposal.clientName || proposal.clientId}</p>
                  <h4 className="card-title">{proposal.deviceName || proposal.deviceKind || t("prop.device")}</h4>
                  <p className="card-sub mono">{proposal.id}</p>
                </div>
                <div className="card-tools">
                  <span className={expired ? "chip stop" : "chip warn"}>
                    {expired ? t("prop.expired") : t("prop.expires", { time: formatRemaining(remaining) })}
                  </span>
                </div>
              </div>

              <dl className="kv">
                <dt>{t("prop.client")}</dt>
                <dd>{proposal.clientName || proposal.clientId}</dd>
                <dt>{t("prop.device")}</dt>
                <dd>{proposal.deviceName || "-"}</dd>
                <dt>{t("prop.vendor")}</dt>
                <dd>{proposal.vendor || "-"}</dd>
                <dt>{t("prop.os")}</dt>
                <dd>
                  {osFamilyLabel(t, proposal.osHint)} · {protocolLabel(t, proposal.protocolHint)}
                </dd>
                <dt>{t("prop.address")}</dt>
                <dd className="mono">{address}</dd>
                <dt>{t("prop.username")}</dt>
                <dd className="mono">{proposal.suggestedUsername || "-"}</dd>
                <dt>{t("prop.note")}</dt>
                <dd>{proposal.note || t("common.none")}</dd>
              </dl>

              <div className="form-grid">
                <label className="field">
                  <span>{t("prop.alias")}</span>
                  <input
                    className="input"
                    value={alias}
                    placeholder={proposal.suggestedAlias}
                    onChange={(event) => setAliasEdits((current) => ({ ...current, [proposal.id]: event.target.value }))}
                  />
                </label>
                <label className="field">
                  <span>{t("prop.username")}</span>
                  <input
                    className="input"
                    value={username}
                    placeholder={proposal.suggestedUsername}
                    autoComplete="off"
                    onChange={(event) => setUsernameEdits((current) => ({ ...current, [proposal.id]: event.target.value }))}
                  />
                </label>
              </div>

              <div className="btn-row">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busy || expired || username.trim() === ""}
                  onClick={() => void onApprove(proposal.id, alias.trim(), username.trim())}
                >
                  {t("prop.approve")}
                </button>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={busy}
                  onClick={() => void onReject(proposal.id)}
                >
                  {t("prop.reject")}
                </button>
                <span className="hint">{t("prop.expiryHint")}</span>
              </div>
            </section>
          );
        })}
      </div>
    </article>
  );
}
