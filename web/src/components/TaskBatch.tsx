import { useEffect, useRef, useState } from "react";
import {
  fetchLocalDevicePolicies,
  fetchLocalFiles,
  manageService,
  readLocalFile,
  submitChange,
} from "../api";
import type { OnboardDevice, FileReadResult } from "../types";
import { useT } from "../i18n";
import { labelFor } from "./CodeLabel";

type Mode = "config" | "service";
type Option = { value: string; label: string };
type Row = {
  device: OnboardDevice;
  options: Option[];
  ref: string;
  token?: string;
  state?: string;
  file?: FileReadResult;
  receipt?: string;
  result?: string;
};

// Stage proposals or individual previews only. A confirmation token is
// consumed by one owner click on one device, never by a batch loop.
export function TaskBatch({
  targets,
  disabled,
}: {
  targets: OnboardDevice[];
  disabled: boolean;
}) {
  const t = useT();
  const [mode, setMode] = useState<Mode>();
  const [rows, setRows] = useState<Row[]>([]);
  const [content, edit] = useState("");
  const [action, choose] = useState<"start" | "stop" | "restart">("restart");
  const [busy, setBusy] = useState(false);
  const [review, setReview] = useState(false);
  const [failed, error] = useState(false);
  const [submitted, submit] = useState(false);
  const running = useRef(false);
  const stop = useRef(false);
  useEffect(
    () => () => {
      stop.current = true;
    },
    [],
  );
  const invalid =
    disabled ||
    targets.length === 0 ||
    targets.length > 5 ||
    targets.some((d) => d.osFamily !== "linux" || !d.inspectionCard?.version);
  useEffect(() => {
    if (invalid) stop.current = true;
  }, [invalid]);
  async function run(fn: () => Promise<void>) {
    if (invalid || running.current) return;
    running.current = true;
    stop.current = false;
    setBusy(true);
    error(false);
    try {
      await fn();
    } catch {
      error(true);
    } finally {
      running.current = false;
      setBusy(false);
    }
  }
  function patch(i: number, change: Partial<Row>) {
    setRows((cur) => cur.map((r, j) => (j === i ? { ...r, ...change } : r)));
  }
  function reset() {
    setMode(undefined);
    setRows([]);
    edit("");
    setReview(false);
    submit(false);
    error(false);
  }
  async function load(kind: Mode) {
    reset();
    const policies = kind === "service" ? await fetchLocalDevicePolicies() : [];
    const files = kind === "config" ? await fetchLocalFiles() : [];
    setMode(kind);
    setRows(
      targets.map((device) => ({
        device,
        ref: "",
        options:
          kind === "service"
            ? (
                policies.find((p) => p.deviceId === device.id)
                  ?.allowedServices ?? []
              ).map((value) => ({ value, label: value }))
            : files
                .filter((f) => f.deviceId === device.id && f.allowChange)
                .map((f) => ({
                  value: f.fileRef,
                  label: f.label + " · " + (f.path || f.fileRef),
                })),
      })),
    );
  }
  async function preview() {
    setReview(true);
    for (const [i, r] of rows.entries()) {
      if (stop.current) {
        error(true);
        return;
      }
      const { device: d, ref } = r;
      try {
        if (mode === "service") {
          const res = await manageService(
            d.id,
            d.inspectionCard!.version!,
            action,
            ref,
          );
          if (res.outcome !== "preview" || !res.token) {
            patch(i, {
              result:
                res.outcome === "protected"
                  ? t("svc.protected")
                  : t("svc.changed"),
            });
            error(true);
            return;
          }
          patch(i, { token: res.token, state: res.state });
        } else {
          const file = await readLocalFile(d.id, ref);
          if (file.fileRef !== ref || !file.sha256) throw new Error();
          patch(i, {
            file,
            ...(file.content === content ? { result: t("batch.skip") } : {}),
          });
        }
      } catch {
        patch(i, {
          result: t(mode === "service" ? "svc.failed" : "change.error"),
        });
        error(true);
        return;
      }
    }
  }
  async function confirm(r: Row, i: number) {
    if (!r.token || failed || !review || mode !== "service") return;
    patch(i, { token: undefined });
    try {
      const res = await manageService(
        r.device.id,
        r.device.inspectionCard!.version!,
        action,
        r.ref,
        r.token,
      );
      if (res.outcome === "verified") {
        patch(i, { result: t("svc.verified") });
        return;
      }
      if (
        res.outcome === "changed" ||
        res.outcome === "mismatch" ||
        res.outcome === "failed"
      ) {
        patch(i, { result: t(`svc.${res.outcome}`) });
        error(true);
        return;
      }
    } catch {
      /* Delivery is uncertain. Do not offer the same confirmation again. */
    }
    patch(i, { result: t("svc.unknown") });
    error(true);
  }
  async function propose() {
    if (
      mode !== "config" ||
      submitted ||
      failed ||
      !review ||
      rows.some((r) => !r.file)
    )
      return;
    submit(true);
    for (const [i, r] of rows.entries()) {
      if (r.result) continue;
      if (stop.current) {
        patch(i, { result: t("batch.skip") });
        continue;
      }
      try {
        const receipt = await submitChange({
          deviceId: r.device.id,
          fileRef: r.ref,
          content,
          baseSha256: r.file!.sha256,
        });
        if (!receipt.requestId || receipt.status !== "pending_approval")
          throw new Error();
        patch(i, {
          receipt: receipt.requestId,
          result: labelFor(t, "change", receipt.status),
        });
      } catch {
        patch(i, { result: t("change.unknown") });
        error(true);
        stop.current = true;
      }
    }
  }
  const canReview =
    rows.length > 0 &&
    rows.every((r) => r.ref) &&
    (mode === "service" ||
      (!!content && new TextEncoder().encode(content).length <= 32768));
  return (
    <article className="card stack plan-batch">
      <h3>{t("plans.batch")}</h3>
      <p className="hint">{t("plans.batchHint")}</p>
      <div className="filter-bar">
        {!mode && (
          <>
            <button
              className="btn"
              disabled={invalid || busy}
              onClick={() => void run(() => load("service"))}
            >
              {t("svc.title")}
            </button>
            <button
              className="btn"
              disabled={invalid || busy}
              onClick={() => void run(() => load("config"))}
            >
              {t("files.title")}
            </button>
          </>
        )}
        {mode === "service" && (
          <select
            className="select"
            aria-label={t("svc.title")}
            value={action}
            disabled={busy || review}
            onChange={(e) => choose(e.target.value as typeof action)}
          >
            {(["start", "stop", "restart"] as const).map((a) => (
              <option value={a} key={a}>
                {t(`svc.${a}`)}
              </option>
            ))}
          </select>
        )}
        {mode && !busy && (
          <button className="btn" onClick={reset}>
            {t("common.cancel")}
          </button>
        )}
        {busy && (
          <button
            className="btn"
            onClick={() => {
              stop.current = true;
            }}
          >
            {t("batch.stop")}
          </button>
        )}
      </div>
      {mode === "config" && (
        <label>
          {t("sftp.after")} · UTF-8 ≤ 32 KiB
          <textarea
            className="input mono"
            readOnly={busy || review}
            rows={5}
            maxLength={32768}
            value={content}
            onChange={(e) => edit(e.target.value)}
          />
        </label>
      )}
      {mode === "service" && review && (
        <p className="hint">{t("svc.warning")}</p>
      )}
      {rows.map((r, i) => (
        <section key={r.device.id} className="job-row">
          <div className="filter-bar">
            <strong>
              {r.device.alias} · {r.device.code}
            </strong>
            <code>
              {r.device.username}@{r.device.address}:{r.device.port}
            </code>
            <select
              className="select"
              aria-label={r.device.code}
              disabled={busy || review}
              value={r.ref}
              onChange={(e) => patch(i, { ref: e.target.value })}
            >
              <option value="">—</option>
              {r.options.map((o) => (
                <option value={o.value} key={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
            {!r.options.length && (
              <span>{t(mode === "service" ? "svc.scope" : "change.opt")}</span>
            )}
            {r.state && <span>{r.state}</span>}
            {r.token && !failed && (
              <button
                className="btn btn-primary"
                disabled={invalid || busy}
                onClick={() => void run(() => confirm(r, i))}
              >
                {t("svc.confirm")} · {t(`svc.${action}`)} {r.ref} ·{" "}
                {r.device.code}
              </button>
            )}
          </div>
          {r.file && (
            <div>
              {t("sftp.before")} <pre className="code">{r.file.content}</pre>
            </div>
          )}
          {r.result && (
            <span role="status">
              {r.result} {r.receipt}
            </span>
          )}
        </section>
      ))}
      {mode && !review && (
        <button
          className="btn"
          disabled={!canReview || invalid || busy}
          onClick={() => void run(preview)}
        >
          {t(mode === "service" ? "svc.preview" : "change.preview")}
        </button>
      )}
      {mode === "config" && review && !submitted && !failed && (
        <button
          className="btn"
          disabled={invalid || busy || !rows.some((r) => r.file && !r.result)}
          onClick={() => void run(propose)}
        >
          {t("plans.submit")}
        </button>
      )}
      {submitted && (
        <p className="hint">
          {t("change.title")} · {t("plans.batchHint")}
        </p>
      )}
      {failed && <p role="alert">{t("batch.error")}</p>}
    </article>
  );
}
