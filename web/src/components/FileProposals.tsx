import { useState } from "react";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";
import { decideFileProposal, type FileProposal, type FileReview } from "../api";
import { CodeLabel } from "./CodeLabel";

export default function FileProposals({ rows, refresh }: { rows: FileProposal[]; refresh: () => void }) {
  const t = useT();
  const lang = useLang();
  const [busy, setBusy] = useState(false);
  const [review, setReview] = useState<{ id: string; result: FileReview }>();
  const [message, setMessage] = useState("");
  async function decide(p: FileProposal, action: "preview" | "confirm" | "deny", token?: string) {
    if (busy) return;
    setBusy(true);
    setReview(undefined);
    setMessage("");
    try {
      const result = await decideFileProposal(p.id, action, token);
      if (result.status === "preview" && result.token) setReview({ id: p.id, result });
      else setMessage(t(result.status === "denied" ? "appr.decision.denied" : result.status === "completed" ? "code.ok" : result.status === "failed" ? "sftp.failed" : "code.status_unknown"));
    } catch {
      setMessage(t(action === "confirm" ? "code.status_unknown" : "m3.reviewFailed"));
    } finally {
      setBusy(false);
      refresh();
    }
  }
  if (!rows.length && !message) return null;
  return <section className="stack">
    <h2 className="section-title">{t("m3.requests")}</h2>
    {message && <span role="status">{message}</span>}
    {rows.map((p) => {
      const view = review?.id === p.id ? review.result : undefined;
      return <article key={p.id} className="panel stack">
        <strong><CodeLabel raw={p.operation} /> · {p.client} → {p.device}</strong>
        <bdi className="mono">{p.target}</bdi>
        <span className="hint">{t("appr.expires")} {formatStamp(p.expires, lang)} · {p.id}</span>
        {view && <div className="cmd-review">
          {view.existing && <><strong>{t("sftp.before")}</strong><pre>{view.before}</pre></>}
          {p.operation !== "file_delete" && <><strong>{t("sftp.after")} {view.backupTime ? formatStamp(new Date(view.backupTime * 1000).toISOString(), lang) : ""}</strong><pre>{view.after}</pre></>}
          {t("sftp.confirm")}
        </div>}
        <div className="svc-actions">
          <button type="button" className="btn" disabled={busy} onClick={() => void decide(p,"preview")}>{t("vault.preview")}</button>
          <button type="button" className="btn" disabled={busy} onClick={() => void decide(p,"deny")}>{t("appr.deny")}</button>
          {view?.token && <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void decide(p,"confirm",view.token)}>{t("appr.approve")} · <CodeLabel raw={p.operation} /></button>}
        </div>
      </article>;
    })}
  </section>;
}
