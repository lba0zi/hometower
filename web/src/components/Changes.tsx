import { Identifiers, labelFor } from "./CodeLabel";
import { useState, useRef } from "react";
import { getChanges, submitChange, decideChange } from "../api";
import type { Change } from "../api";
import type { RegisteredFile, FileReadResult } from "../types";
import { useLang, useT } from "../i18n";
import { formatStamp } from "../format";

function diff(before: string, after: string) {
  const lines = (s: string) => s.split("\n").map((line) => line.replaceAll("\r", "␍"));
  const a = lines(before),
    b = lines(after);
  const out: string[] = [];
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] === b[i]) out.push(`  ${i + 1}  ${a[i]}`);
    else {
      if (i < a.length) out.push(`− ${i + 1}  ${a[i]}`);
      if (i < b.length) out.push(`+ ${i + 1}  ${b[i]}`);
    }
  }
  return out.map((line, index) => (
    <span
      key={index}
      className={line.startsWith("+") ? "delta add" : line.startsWith("−") ? "delta remove" : "delta"}
    >
      {line}
      {"\n"}
    </span>
  ));
}

function Editor({ read, preview }: { read: FileReadResult; preview: (value: string) => void }) {
  const t = useT();
  const [content, setContent] = useState(read.content);
  const revision = useRef(0);
  const [invalid, setInvalid] = useState(false);
  return (
    <div className="wizard-block">
      <p className="block-title">
        {read.label} · {read.fileRef}
      </p>
      <input
        type="file"
        aria-label={read.label + " · UTF-8"}
        accept=".json,.txt"
        onChange={async (e) => {
          const file = e.target.files?.[0];
          if (!file) return;
          const seq = ++revision.current;
          setInvalid(true);
          try {
            if (file.size > 32768) return;
            const data = await file.arrayBuffer();
            if (seq !== revision.current) return;
            setContent(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data));
            setInvalid(false);
          } catch {
            if (seq === revision.current) setInvalid(true);
          }
        }}
      />
      {invalid && <p role="alert">UTF-8 · ≤ 32 KiB</p>}
      <textarea
        rows={6}
        className="input mono"
        aria-label={read.label}
        value={content}
        onChange={(e) => {
          revision.current++;
          setContent(e.target.value);
          setInvalid(false);
        }}
      />
      <button className="btn" disabled={invalid || content === read.content} onClick={() => preview(content)}>
        {t("change.preview")}
      </button>
    </div>
  );
}

export function Changes({
  files,
  read,
}: {
  files: RegisteredFile[];
  read: (FileReadResult & { deviceId: string }) | null;
}) {
  const t = useT(),
    lang = useLang();
  const [items, setItems] = useState<Change[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const file = files.find((f) => f.deviceId === read?.deviceId && f.fileRef === read?.fileRef && f.allowChange);
  async function refresh(action?: () => Promise<unknown>) {
    setBusy(true);
    setError(false);
    try {
      if (action) await action();
      setItems((await getChanges()).changes.sort((a, b) => b.createdAt.localeCompare(a.createdAt)));
    } catch {
      setItems(null);
      setError(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <fieldset className="change-panel" disabled={busy}>
      <legend>{t("change.title")}</legend>
      {file && read && (
        <Editor
          key={read.deviceId + read.fileRef + read.sha256}
          read={read}
          preview={(content) =>
            void refresh(() =>
              submitChange({ deviceId: file.deviceId, fileRef: file.fileRef, content, baseSha256: read.sha256 }),
            )
          }
        />
      )}
      <button className="btn btn-sm" onClick={() => void refresh()}>
        {t("topbar.refresh")}
      </button>
      {error && <p role="alert">{t("change.error")}</p>}
      {items?.length === 0 && <p>{t("appr.empty")}</p>}
      {items?.map((c) => {
        const decide = (op: string) => void refresh(() => decideChange(c.requestId, op));
        return (
          <section className="wizard-block" key={c.requestId}>
            <p className="block-title">
              {c.fileLabel} ·{" "}
              {c.kind === "restore"
                ? t("code.config_restore")
                : c.kind === "update"
                  ? t("code.config_update")
                  : c.kind}{" "}
              ·{" "}
              <span className={c.status === "pending_approval" ? "chip warn" : "chip"}>
                {labelFor(t, "change", c.status)}
              </span>
              {c.resultCode && (
                <span className="hint">
                  {t("ui.result")} · {labelFor(t, "result", c.resultCode)}
                </span>
              )}
            </p>
            <p>
              {t("appr.device")} {c.deviceCode} · {t("appr.client")} {c.clientCode} · {c.fileRef}
            </p>
            <p className="hint">
              {c.requestId} · {t("appr.policy")} {c.policyVersion} · {t("appr.expires")}{" "}
              {formatStamp(c.expiresAt, lang)}
            </p>
            <Identifiers values={[c.kind, c.status, c.resultCode]} />
            {c.status === "pending_approval" && (
              <>
                <pre className="code">{diff(c.before, c.after)}</pre>
                <div className="mono hint">
                  SHA-256 · {c.baseSha256} → {c.newSha256}
                </div>
                <div className="btn-row">
                  <button className="btn btn-danger" onClick={() => decide("deny")}>
                    {t("appr.deny")}
                  </button>
                  <button
                    className="btn btn-primary"
                    disabled={!(Date.parse(c.expiresAt) > Date.now())}
                    onClick={() => decide("approve")}
                  >
                    {t("change.apply")}
                  </button>
                </div>
              </>
            )}
            {c.readBackVerified && (
              <>
                <p>{t("change.verified")}</p>
                <button className="btn btn-sm" onClick={() => decide("restore")}>
                  {t("change.restore")}
                </button>
              </>
            )}
            {["status_unknown", "applying"].includes(c.status) && <p role="alert">{t("change.unknown")}</p>}
            {["conflict", "failed", "expired", "canceled"].includes(c.status) && <p>{t("change.error")}</p>}
          </section>
        );
      })}
    </fieldset>
  );
}
