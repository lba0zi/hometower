import { useRef, useState } from "react";
import { reviewOperation, type OperationReview } from "../api";
import { useT, useLang, type MessageKey } from "../i18n";
import { formatStamp } from "../format";
const verb = {
  start: "svc.start",
  stop: "svc.stop",
  restart: "svc.restart",
  terminate: "mon.end",
} as const;
const states: Record<string, MessageKey> = {
  pending: "appr.decision.pending",
  denied: "appr.decision.denied",
  invalidated: "code.denied_policy_changed",
  expired: "code.denied_approval_expired",
  unknown: "svc.unknown",
  failed: "svc.failed",
  changed: "svc.changed",
  mismatch: "svc.mismatch",
  running: "svc.working",
  checking: "inspect.running",
  preview: "svc.preview",
  verified: "svc.verified",
};
function Review({
  item,
  refresh,
}: {
  item: OperationReview;
  refresh: () => void;
}) {
  const t = useT(),
    lang = useLang();
  const lock = useRef(false);
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [reason, setReason] = useState("unneeded");
  const [message, show] = useState<MessageKey>();
  const proc = item.operation === "terminate";
  const active = item.status === "pending" || item.status === "preview";
  async function act(action: "preview" | "confirm" | "deny") {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setToken("");
    show(undefined);
    try {
      const r = await reviewOperation(
        item.id,
        action,
        action === "confirm" ? token : "",
        action === "deny" ? reason : "",
      );
      setToken(r.confirm ?? "");
    } catch {
      show(action === "confirm" ? "svc.unknown" : "svc.changed");
    } finally {
      lock.current = false;
      setBusy(false);
      refresh();
    }
  }
  return (
    <article
      className="card stack"
      style={{ padding: 16, overflowWrap: "anywhere" }}
    >
      <strong>
        {item.client} → {item.device} · {t(verb[item.operation])}{" "}
        <bdi>{item.target}</bdi>
      </strong>
      <span>
        {t(
          proc && item.status === "verified"
            ? "mon.done"
            : (states[item.status] ?? "svc.unknown"),
        )}{" "}
        {item.state && <bdi>{item.state}</bdi>}
      </span>
      <small>
        {item.id} · {t("appr.expires")} {formatStamp(item.expires, lang)}
      </small>
      {active && (
        <>
          <p className="hint">{t(proc ? "mon.risk" : "svc.warning")}</p>
          <div className="filter-bar">
            {token && item.status === "preview" ? (
              <button
                className="btn btn-danger"
                disabled={busy}
                onClick={() => void act("confirm")}
              >
                {t("svc.confirm")} · {t(verb[item.operation])}
              </button>
            ) : (
              <button
                className="btn"
                disabled={busy}
                onClick={() => void act("preview")}
              >
                {t("svc.preview")}
              </button>
            )}
            <select
              className="select"
              value={reason}
              aria-label={t("ops.reason")}
              onChange={(e) => setReason(e.target.value)}
            >
              {(["unneeded", "risk", "scope"] as const).map((k) => (
                <option key={k} value={k}>
                  {t(`ops.${k}`)}
                </option>
              ))}
            </select>
            <button
              className="btn"
              disabled={busy}
              onClick={() => void act("deny")}
            >
              {t("appr.deny")}
            </button>
          </div>
        </>
      )}
      {message && <p role="alert">{t(message)}</p>}
    </article>
  );
}
export default function OperationReviews({
  items,
  refresh,
}: {
  items: OperationReview[];
  refresh: () => void;
}) {
  const t = useT();
  if (!items.length) return null;
  return (
    <section className="stack">
      <h2 className="section-title">{t("ops.title")}</h2>
      {items.map((p) => (
        <Review key={p.id} item={p} refresh={refresh} />
      ))}
    </section>
  );
}
