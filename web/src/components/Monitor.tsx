import { useState, useRef, useEffect } from "react";
import { manageService, type ProcessRow, type ServiceResult } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";
import "./monitor.css";
type Props = {
  device: OnboardDevice;
  version: string;
  busy: boolean;
  act: (run: () => Promise<unknown>) => Promise<void>;
};
export default function Monitor({ device, version, busy, act }: Props) {
  const t = useT();
  const [tab, setTab] = useState<"logs" | "processes">("logs");
  const [data, setData] = useState<ServiceResult>();
  const [stamp, setStamp] = useState("");
  const [filter, setFilter] = useState("");
  const [mode, setMode] = useState("");
  const [page, setPage] = useState(0);
  const [message, setMessage] = useState("");
  const [review, setReview] = useState<{ row: ProcessRow; token: string }>();
  const [loading, setLoading] = useState(false);
  const lock = useRef(false);
  const disabled = loading || busy;
  useEffect(() => {
    if (!review) return;
    const timer = window.setTimeout(() => setReview(undefined), 60000);
    return () => window.clearTimeout(timer);
  }, [review]);
  function reset() {
    setData(undefined);
    setReview(undefined);
    setFilter("");
    setMode("");
    setPage(0);
    setMessage("");
    setStamp("");
  }
  async function run(row?: ProcessRow, token = "") {
    if (disabled || lock.current) return;
    lock.current = true;
    setLoading(true);
    setReview(undefined);
    setMessage("");
    if (!row || token) {
      setData(undefined);
      setStamp("");
      setPage(0);
    }
    try {
      await act(async () => {
        try {
          const res = await manageService(device.id, version, row ? "terminate" : tab, row?.ref ?? "", token);
          if (res.outcome === "listed") {
            setData(res);
            setStamp(new Date().toLocaleTimeString());
          } else if (res.outcome === "preview" && row && res.token) setReview({ row, token: res.token });
          else
            setMessage(
              res.outcome === "verified"
                ? t("mon.done")
                : res.outcome === "unknown"
                  ? t("svc.unknown")
                  : res.outcome === "changed"
                    ? t("svc.changed")
                    : t("mon.fail"),
            );
        } catch {
          setMessage(token ? t("svc.unknown") : t("mon.fail"));
        }
      });
    } finally {
      setLoading(false);
      lock.current = false;
    }
  }
  const logs = tab === "logs";
  const match = (s: string) => s.toLowerCase().includes(filter.trim().toLowerCase());
  const items = logs
    ? (data?.logs ?? []).filter((l) => (!mode || mode === l.level) && match(l.text)).reverse()
    : (data?.processes ?? [])
        .filter((p) => match([p.name, p.pid, p.uid, p.state].join(" ")))
        .sort((a, b) => (mode === "pid" ? a.pid - b.pid : b.rss - a.rss));
  const pages = Math.ceil(items.length / 12);
  const peak = Math.max(1, ...(data?.processes ?? []).map((p) => p.rss));
  return (
    <section className="wizard-block monitor" aria-busy={loading}>
      <div className="svc-head">
        <div className="svc-actions">
          {(["logs", "processes"] as const).map((k) => (
            <button
              key={k}
              type="button"
              className="btn"
              aria-pressed={tab === k}
              disabled={disabled}
              onClick={() => {
                if (tab !== k) {
                  reset();
                  setTab(k);
                }
              }}
            >
              {t(k === "logs" ? "mon.logs" : "mon.proc")}
            </button>
          ))}
        </div>
        <bdi>HT–84 / {logs ? "LOG" : "PID"} ▰▰▰</bdi>
      </div>
      <p className="hint">{t(logs ? "mon.privacy" : "mon.scope")}</p>
      <div className="svc-actions">
        <button type="button" className="btn btn-sm" disabled={disabled} onClick={() => void run()}>
          {loading ? t("svc.working") : t("topbar.refresh")}
        </button>
        {data && (
          <>
            <time>
              {stamp} · {items.length}
            </time>
            <button type="button" disabled={disabled} className="btn btn-sm" onClick={reset}>
              {t("mon.clear")}
            </button>
          </>
        )}
      </div>
      <div role="status">{message}</div>
      {data && (
        <>
          <div className="mon-tools">
            <input
              className="input"
              type="search"
              aria-label={t("mon.filter")}
              placeholder={t("mon.filter")}
              value={filter}
              onChange={(e) => {
                setFilter(e.target.value);
                setPage(0);
                setReview(undefined);
              }}
            />
            <select
              className="input"
              value={mode}
              aria-label={logs ? t("mon.logs") : t("mon.proc")}
              onChange={(e) => {
                setMode(e.target.value);
                setPage(0);
                setReview(undefined);
              }}
            >
              {logs ? (
                <>
                  <option value="">{t("disc.filter.all")}</option>
                  <option value="warn">{t("mon.warn")}</option>
                  <option value="error">{t("code.error")}</option>
                </>
              ) : (
                <>
                  <option value="">RSS ↓</option>
                  <option value="pid">PID ↑</option>
                </>
              )}
            </select>
          </div>
          <div className="mon-screen">
            {!items.length && <p>{t("common.empty")}</p>}
            {items.slice(page * 12, page * 12 + 12).map((p, i) =>
              "text" in p ? (
                <div key={i} className="mon-line" data-level={p.level}>
                  <b>{p.level === "error" ? "ERR" : p.level === "warn" ? "WRN" : "INF"}</b>
                  <bdi>{p.text}</bdi>
                </div>
              ) : (
                <div key={p.pid}>
                  <div className="mon-row">
                    <strong>
                      <bdi>{p.name}</bdi> · {p.state}
                      <small>
                        PID {p.pid} / UID {p.uid}
                      </small>
                    </strong>
                    <span>
                      {(p.rss / 1024).toFixed(1)} MiB
                      <meter aria-label="RSS" min="0" max={peak} value={p.rss} />
                    </span>
                    {p.ref && (
                      <button type="button" className="btn btn-sm" disabled={disabled} onClick={() => void run(p)}>
                        {t("mon.end")}
                      </button>
                    )}
                  </div>
                  {review?.row === p && (
                    <div className="mon-confirm" role="alert">
                      <strong>
                        {t("mon.review")} · {device.alias} ({device.address}) / {p.name} · PID {p.pid} · UID {p.uid}
                      </strong>
                      <p>{t("mon.risk")}</p>
                      <button type="button" className="btn btn-sm" onClick={() => setReview(undefined)}>
                        {t("common.cancel")}
                      </button>{" "}
                      <button
                        type="button"
                        disabled={disabled}
                        className="btn btn-sm"
                        onClick={() => void run(p, review.token)}
                      >
                        {t("svc.confirm")}
                      </button>
                    </div>
                  )}
                </div>
              ),
            )}
          </div>
          {pages > 1 && (
            <div className="svc-head">
              <button
                type="button"
                className="btn btn-sm"
                disabled={!page || disabled}
                onClick={() => {
                  setReview(undefined);
                  setPage(page - 1);
                }}
              >
                {t("module.prev")}
              </button>
              {page + 1} / {pages}
              <button
                type="button"
                className="btn btn-sm"
                disabled={page + 1 >= pages || disabled}
                onClick={() => {
                  setReview(undefined);
                  setPage(page + 1);
                }}
              >
                {t("module.next")}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
