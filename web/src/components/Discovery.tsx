import { useState } from "react";
import type { DiscoveryLead } from "../types";
import { useT } from "../i18n";
import { formatStamp } from "../format";
import { RadarIcon } from "./Icons";

interface DiscoveryProps {
  leads: DiscoveryLead[];
  discoveryEnabled: boolean;
  busy: boolean;
  onToggle: (enabled: boolean) => Promise<void>;
  onScan: () => Promise<void>;
  onIgnore: (id: string) => Promise<void>;
  onUnsupported: (id: string, reason: string) => Promise<void>;
  onAdopt: (id: string, username: string) => Promise<void>;
}

export default function Discovery({
  leads,
  discoveryEnabled,
  busy,
  onToggle,
  onScan,
  onIgnore,
  onUnsupported,
  onAdopt,
}: DiscoveryProps) {
  const t = useT();
  const [reason, setReason] = useState<string>("");
  const [user, setUser] = useState<string>("");

  const guard = async (run: () => Promise<void>) => {
    try {
      await run();
    } catch {
      /* the console already reported the refusal */
    }
  };

  return (
    <article className="card">
      <div className="card-head">
        <div>
          <p className="eyebrow">
            <RadarIcon width={12} height={12} /> {t("disc.title")}
          </p>
          <h3 className="card-title">{t("disc.title")}</h3>
          <p className="card-sub">{t("disc.sub")}</p>
        </div>
        <div className="card-tools">
          <span className={discoveryEnabled ? "chip warn" : "chip"}>
            {t("stat.policy.discovery")} {discoveryEnabled ? t("stat.policy.on") : t("stat.policy.off")}
          </span>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy}
            onClick={() => void guard(() => onToggle(!discoveryEnabled))}
          >
            {discoveryEnabled ? t("disc.on") : t("disc.off")}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || !discoveryEnabled}
            onClick={() => void guard(() => onScan())}
          >
            {t("disc.scan")}
          </button>
        </div>
      </div>

      <div className="form-grid">
        <label className="field">
          <span>{t("disc.reason")}</span>
          <input className="input" value={reason} onChange={(event) => setReason(event.target.value)} />
        </label>
        <label className="field">
          <span>{t("disc.user")}</span>
          <input className="input" value={user} onChange={(event) => setUser(event.target.value)} />
        </label>
      </div>

      {leads.length === 0 ? (
        <p className="empty">{t("disc.empty")}</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>{t("disc.host")}</th>
                <th>{t("disc.address")}</th>
                <th>{t("disc.service")}</th>
                <th>{t("disc.state")}</th>
                <th>{t("disc.source")}</th>
                <th>{t("disc.discovered")}</th>
                <th>{t("common.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {leads.map((lead) => (
                <tr key={lead.id}>
                  <td>
                    {lead.hostname}
                    {lead.note !== undefined && lead.note !== "" && <p className="hint">{lead.note}</p>}
                  </td>
                  <td className="mono">
                    {lead.address}:{lead.port}
                  </td>
                  <td>{lead.serviceType}</td>
                  <td>
                    <span className={lead.state === "adopted" ? "chip ok" : "chip"}>
                      {lead.state === "adopted" ? t("disc.adopted") : lead.state}
                    </span>
                  </td>
                  <td>{lead.source}</td>
                  <td>{formatStamp(lead.discoveredAt)}</td>
                  <td>
                    <div className="btn-row">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy}
                        onClick={() => void guard(() => onIgnore(lead.id))}
                      >
                        {t("disc.ignore")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy || reason.trim() === ""}
                        onClick={() => void guard(() => onUnsupported(lead.id, reason.trim()))}
                      >
                        {t("disc.unsupported")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={busy || user.trim() === "" || lead.state === "adopted"}
                        onClick={() => void guard(() => onAdopt(lead.id, user.trim()))}
                      >
                        {t("disc.adopt")}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </article>
  );
}
