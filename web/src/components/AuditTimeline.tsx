import { Identifiers, labelFor } from "./CodeLabel";
import { useMemo, useState } from "react";
import type { AuditEvent } from "../types";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";

type Bucket = "all" | "allowed" | "pending" | "denied" | "blocked" | "failed";

function bucketOf(decision: string): Exclude<Bucket, "all"> | "other" {
  switch (decision) {
    case "auto_allowed":
    case "approved":
      return "allowed";
    case "approval_pending":
      return "pending";
    case "denied":
      return "denied";
    case "blocked":
    case "interrupted":
      return "blocked";
    case "failed":
      return "failed";
    default:
      return "other";
  }
}

function toneOf(decision: string): string {
  switch (bucketOf(decision)) {
    case "allowed":
      return "tl-dot ok";
    case "pending":
      return "tl-dot info";
    case "denied":
      return "tl-dot warn";
    case "other":
      return "tl-dot";
    default:
      return "tl-dot stop";
  }
}

interface AuditTimelineProps {
  events: AuditEvent[];
}

export default function AuditTimeline({ events }: AuditTimelineProps) {
  const t = useT();
  const lang = useLang();
  const list = events ?? [];
  const [query, setQuery] = useState<string>("");
  const [bucket, setBucket] = useState<Bucket>("all");

  const [client, caller] = useState("");
  const [device, target] = useState("");
  const [start, from] = useState("");
  const [end, until] = useState("");
  const [permissions, historyOnly] = useState(false);
  const [related, trace] = useState("");
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const min = start ? new Date(start + "T00:00:00").getTime() : -Infinity;
    const max = end ? new Date(end + "T23:59:59.999").getTime() : Infinity;
    return list
      .filter(
        (e) =>
          (!permissions || /^(grant_|client_|permission_|access_)/.test(e.action)) &&
          (!device || e.deviceCode === device) &&
          (!client || e.clientCode === client) &&
          (!related || e.requestId === related) &&
          (!start || Date.parse(e.time) >= min) &&
          (!end || Date.parse(e.time) <= max),
      )
      .filter((event) =>
        bucket === "all" ? true : bucketOf(event.decision) === bucket,
      )
      .filter((event) => {
        if (needle === "") {
          return true;
        }
        const haystack = [
          event.clientCode,
          event.deviceCode,
          event.action,
          event.decision,
          event.resultCode,
          labelFor(t, "action", event.action),
          labelFor(t, "decision", event.decision),
          labelFor(t, "result", event.resultCode),
          event.requestId ?? "",
          event.policyVersion,
          event.note ?? "",
        ]
          .join(" ")
          .toLowerCase();
        return haystack.includes(needle);
      })
      .slice()
      .reverse();
  }, [list, query, bucket, t, device, client, start, end, related, permissions]);

  function download() {
    // Deliberately exclude notes, free text and all non-contract fields.
    const data = filtered.map(
      ({
        time,
        clientCode,
        deviceCode,
        action,
        decision,
        resultCode,
        requestId,
        durationMs,
        policyVersion,
      }) => ({
        time,
        clientCode,
        deviceCode,
        action,
        decision,
        resultCode,
        requestId,
        durationMs,
        policyVersion,
      }),
    );
    const link = document.createElement("a");
    link.href = URL.createObjectURL(
      new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
    );
    link.download = "HomeTower-audit.json";
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }
  return (
    <>
      <div className="filter-bar">
        <label className="check"><input type="checkbox" checked={permissions}
          onChange={e=>historyOnly(e.target.checked)}/>{t("audit.permissions")}</label>
        <select
          className="select"
          aria-label={t("audit.caller")}
          value={client}
          onChange={(e) => caller(e.target.value)}
        >
          <option value="">{t("audit.caller")}</option>
          {[...new Set(list.map((e) => e.clientCode).filter(Boolean))]
            .sort()
            .map((c) => (
              <option key={c}>{c}</option>
            ))}
        </select>
        <select
          className="select"
          aria-label={t("audit.device")}
          value={device}
          onChange={(e) => target(e.target.value)}
        >
          <option value="">{t("audit.device")}</option>
          {[...new Set(list.map((e) => e.deviceCode).filter(Boolean))]
            .sort()
            .map((d) => (
              <option key={d}>{d}</option>
            ))}
        </select>
        <label>
          {t("audit.from")}{" "}
          <input
            type="date"
            className="input"
            value={start}
            max={end}
            onChange={(e) => from(e.target.value)}
          />
        </label>
        <label>
          {t("audit.until")}{" "}
          <input
            type="date"
            className="input"
            value={end}
            min={start}
            onChange={(e) => until(e.target.value)}
          />
        </label>
        <button
          className="btn btn-sm"
          disabled={!filtered.length}
          onClick={download}
        >
          {t("audit.export")}
        </button>
        {related && (
          <button className="btn btn-sm" onClick={() => trace("")}>
            {related} ×
          </button>
        )}
      </div>
      <div className="filter-bar">
        <input
          className="input"
          type="search"
          value={query}
          placeholder={t("audit.filter.search")}
          aria-label={t("audit.filter.search")}
          onChange={(event) => setQuery(event.target.value)}
        />
        <select
          className="select"
          value={bucket}
          aria-label={t("audit.filter.state")}
          onChange={(event) => setBucket(event.target.value as Bucket)}
        >
          <option value="all">{t("audit.filter.all")}</option>
          <option value="allowed">{t("audit.filter.allowed")}</option>
          <option value="pending">{t("audit.filter.pending")}</option>
          <option value="denied">{t("audit.filter.denied")}</option>
          <option value="blocked">{t("audit.filter.blocked")}</option>
          <option value="failed">{t("audit.filter.failed")}</option>
        </select>
        <span className="hint">
          {t("audit.count", { shown: filtered.length, total: list.length })}
        </span>
      </div>

      {filtered.length === 0 ? (
        <p className="empty">{t("audit.empty")}</p>
      ) : (
        <ol className="timeline">
          {filtered.map((event) => (
            <li className="tl-item" key={event.id}>
              <span className="tl-time">{formatStamp(event.time, lang)}</span>
              <span className="tl-rail">
                <span className={toneOf(event.decision)} />
              </span>
              <div className="tl-main">
                <div className="tl-head">
                  <span className="tl-action">
                    {labelFor(t, "action", event.action)}
                  </span>
                  <span className="tag" title={t("ui.decision")}>
                    {labelFor(t, "decision", event.decision)}
                  </span>
                  <span className="tag" title={t("ui.result")}>
                    {labelFor(t, "result", event.resultCode)}
                  </span>
                </div>
                <div className="tl-meta">
                  <span>
                    {t("audit.caller")}{" "}
                    <span className="mono">{event.clientCode || "-"}</span>
                  </span>
                  <span>
                    {t("audit.device")}{" "}
                    <span className="mono">{event.deviceCode || "-"}</span>
                  </span>
                  <span>{t("audit.duration", { ms: event.durationMs })}</span>
                  <span>
                    {t("audit.policy")}{" "}
                    <span className="mono">{event.policyVersion}</span>
                  </span>
                  {event.requestId !== undefined && event.requestId !== "" && (
                    <span>
                      {t("audit.request")}{" "}
                      <button
                        className="btn btn-sm mono"
                        onClick={() => trace(event.requestId ?? "")}
                      >
                        {event.requestId}
                      </button>
                    </span>
                  )}
                </div>
                <Identifiers
                  values={[event.action, event.decision, event.resultCode]}
                />
                {event.note !== undefined && event.note !== "" && (
                  <p className="tl-note">{event.note}</p>
                )}
              </div>
            </li>
          ))}
        </ol>
      )}
    </>
  );
}
