import { useEffect, useRef, useState } from "react";
import { transfer, type Transfer, type RemoteVersion, type RemoteEntry } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";
import "./sftp.css";
import DirectoryPicker from "./DirectoryPicker";
import type { FileRoot } from "../api";

type Props = {
  device: OnboardDevice;
  version: string;
  busy: boolean;
  act: (run: () => Promise<unknown>) => Promise<void>;
};
const limit = 8 * 1024 * 1024;
function size(n: number) {
  return n >= 1048576 ? (n / 1048576).toFixed(2) + " MiB" : n >= 1024 ? (n / 1024).toFixed(1) + " KiB" : n + " B";
}
function encode(data: ArrayBuffer) {
  const bytes = new Uint8Array(data);
  let str = "";
  for (let i = 0; i < bytes.length; i += 16384) str += String.fromCharCode(...bytes.subarray(i, i + 16384));
  return btoa(str);
}
function save(name: string, data: string) {
  const bytes = Uint8Array.from(atob(data), (x) => x.charCodeAt(0));
  const a = document.createElement("a");
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 30000);
}
function Glyph({ folder }: { folder: boolean }) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 32 28"
      width="32"
      height="28"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
    >
      {folder ? (
        <>
          <path d="M2 22V4h10l4 4h12v4M2 24l4-12h24l-4 12Z" />
          <path d="M7 17h20M6 20h20" opacity=".5" />
        </>
      ) : (
        <>
          <path d="M7 2h12l6 6v18H7zM19 2v7h6" />
          <path d="M11 13h10m-10 4h10m-10 4h6" />
        </>
      )}
    </svg>
  );
}
export default function SFTP({ device, version, busy, act }: Props) {
  const t = useT();
  const [listing, setListing] = useState<{ dir: string; rows: RemoteEntry[]; limited: boolean }>();
  const [editing, setEditing] = useState<{ action: "mkdir" | "rename"; from: string }>();
  const [name, setName] = useState("");
  const [versions, setVersions] = useState<RemoteVersion[]>();
  const [draft, setDraft] = useState<{ name: string; base: string; original: string; text: string; crlf: boolean }>();
  const panel = useRef<HTMLDivElement>(null);
  const [review, setReview] = useState<{ q: Transfer; bytes?: number; before?: number; time?: number }>();
  useEffect(() => {
    if (review || draft || versions || editing) panel.current?.scrollIntoView({ block: "nearest" });
  }, [review, !!draft, !!versions, !!editing]);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);
  const [working, setWorking] = useState(false);
  const [message, setMessage] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const lock = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  useEffect(() => {
    if (!review) return;
    const timer = window.setTimeout(() => {
      setReview(undefined);
      setMessage(t("sftp.changed"));
    }, 60000);
    return () => window.clearTimeout(timer);
  }, [review, t]);
  const dir = listing?.dir ?? "";
  const parts = dir ? dir.split("/") : [];
  const rows = (listing?.rows ?? []).filter((r) => r.name.toLowerCase().includes(search.trim().toLowerCase()));
  const [root, setRoot] = useState<FileRoot>();
  const [changing, setChanging] = useState(false);
  const readOnly = root && !root.writable;
  const disabled = busy || working || changing;
  const send = (request: Transfer) => transfer(device.id, version, { ...request, rootId: root?.id });
  const list = (folder: string): Transfer => ({ action: "list", dir: folder });
  function clear() {
    setListing(undefined);
    setVersions(undefined);
    setDraft(undefined);
    setSearch("");
    setPage(0);
    setMessage("");
    setReview(undefined);
    setEditing(undefined);
  }
  async function run(q: Transfer, file?: File) {
    if (lock.current || disabled) return;
    lock.current = true;
    setWorking(true);
    setMessage("");
    setReview(undefined);
    setEditing(undefined);
    try {
      if (file) {
        if (file.size > limit) {
          setMessage(t("sftp.large"));
          return;
        }
        q = { ...q, data: encode(await file.arrayBuffer()) };
        if (!mounted.current) return;
      }
      await act(async () => {
        try {
          let result = await send(q);
          if (mounted.current && q.action === "upload" && !q.confirm && result.outcome === "exists") {
            q = { ...q, action: "overwrite" };
            result = await send(q);
          }
          if (!mounted.current) return;
          if (result.outcome === "preview" && result.token) {
            setReview({
              q: { ...q, confirm: result.token },
              bytes: file?.size ?? (q.action === "edit" || q.action === "restore" ? result.after : undefined),
              before: result.before,
              time: versions?.find((v) => v.id === q.backup)?.time,
            });
            return;
          }
          if (result.outcome !== "ok") {
            setMessage(
              result.outcome === "unknown"
                ? t("svc.unknown")
                : result.outcome === "preview"
                  ? t("sftp.failed")
                  : t(`sftp.${result.outcome}`),
            );
            return;
          }
          if (q.action === "versions") {
            setVersions(result.versions ?? []);
            if (result.limited) setMessage(t("sftp.limited"));
            return;
          }
          if (q.action === "open" && q.name && result.base) {
            const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
              Uint8Array.from(atob(result.data ?? ""), (c) => c.charCodeAt(0)),
            );
            const original = raw.replaceAll("\r\n", "\n");
            if (original.includes("\r") || (raw.includes("\r\n") && raw.replaceAll("\r\n", "").includes("\n"))) {
              setMessage(t("sftp.binary"));
              return;
            }
            setDraft({ name: q.name, base: result.base, original, text: original, crlf: raw.includes("\r\n") });
            return;
          }
          if (q.action === "download" && q.name) {
            save(q.name, result.data ?? "");
            return;
          }
          let next = result;
          if (q.confirm) {
            setListing(undefined);
            setVersions(undefined);
            setDraft(undefined);
            setMessage(t("sftp.done"));
            next = (await send(list(q.dir)).catch(() => undefined)) ?? { outcome: "failed" };
            if (next.outcome !== "ok") {
              setMessage(t("sftp.done") + " " + t("sftp.failed"));
              return;
            }
          }
          setListing({ dir: q.dir, rows: next.entries ?? [], limited: !!next.limited });
          setPage(0);
          setSearch("");
        } catch {
          setMessage(q.confirm ? t("svc.unknown") : t("sftp.failed"));
        }
      });
    } catch {
      setMessage(t("sftp.failed"));
    } finally {
      lock.current = false;
      setWorking(false);
    }
  }
  function edit(from = "") {
    setName(from);
    setEditing({ from, action: from ? "rename" : "mkdir" });
    setMessage("");
  }
  const hold = disabled || !!review || !!editing || !!draft || !!versions;
  const body = draft
    ? new TextEncoder().encode(draft.crlf ? draft.text.replaceAll("\n", "\r\n") : draft.text)
    : undefined;
  return (
    <section className="wizard-block transfer" aria-busy={working}>
      <div className="svc-head">
        <h4 className="block-title">{t("sftp.title")}</h4>
        <bdi>HT–84 / SFTP</bdi>
      </div>
      <p className="hint">{t("sftp.scope")}</p>
      <DirectoryPicker
        id={device.id}
        version={version}
        disabled={hold}
        active={root}
        lock={setChanging}
        select={(next) => {
          clear();
          setRoot(next);
        }}
      />
      <div className="svc-actions">
        <button type="button" className="btn btn-sm" disabled={hold} onClick={() => void run(list(dir))}>
          {working ? t("svc.working") : listing ? t("topbar.refresh") : t("sftp.open")}
        </button>
        {listing && (
          <>
            <button
              type="button"
              className="btn btn-sm"
              disabled={readOnly || hold}
              onClick={() => input.current?.click()}
            >
              ↑ {t("sftp.upload")}
            </button>
            <input
              type="file"
              disabled={hold}
              hidden
              ref={input}
              aria-label={t("sftp.upload")}
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = "";
                if (file) void run({ action: "upload", dir, name: file.name }, file);
              }}
            />
            <button type="button" className="btn btn-sm" disabled={readOnly || hold} onClick={() => edit()}>
              ＋ {t("sftp.mkdir")}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={hold}
              onClick={() => void run({ action: "versions", dir })}
            >
              {t("sftp.versions")}
            </button>
            <button type="button" className="btn btn-sm" disabled={disabled || !!draft} onClick={clear}>
              {t("common.close")}
            </button>
          </>
        )}
      </div>
      <div role="status">{message}</div>
      {listing && (
        <>
          <div className="ft-path">
            <button type="button" disabled={hold || !dir} onClick={() => void run(list(""))}>
              {root?.path ?? t("sftp.home")}
            </button>
            {parts.map((part, i) => (
              <span key={i}>
                {" "}
                /{" "}
                <button
                  type="button"
                  disabled={hold || i === parts.length - 1}
                  onClick={() => void run(list(parts.slice(0, i + 1).join("/")))}
                >
                  <bdi>{part}</bdi>
                </button>
              </span>
            ))}
          </div>
          <div ref={panel} className="ft-panel">
            {!review && versions && (
              <div className="svc-confirm">
                <div className="svc-head">
                  <strong>
                    {t("sftp.versions")} · {versions.length}
                  </strong>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={disabled}
                    onClick={() => setVersions(undefined)}
                  >
                    {t("common.close")}
                  </button>
                </div>
                <p className="hint">{t("sftp.archive")}</p>
                <div className="ft-screen">
                  {!versions.length && <p>{t("common.empty")}</p>}
                  {versions.map((v) => (
                    <div className="ft-entry" key={v.id}>
                      <Glyph folder={false} />
                      <div>
                        <bdi>{v.name}</bdi>
                        <small>
                          {new Date(v.time * 1000).toLocaleString()} · {size(v.size)} · {v.id.slice(17, 25)}
                        </small>
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={readOnly || disabled}
                        onClick={() => void run({ action: "restore", dir, name: v.name, backup: v.id })}
                      >
                        {t("sftp.restore")}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {!review && draft && body && (
              <div className="svc-confirm">
                <div className="svc-head">
                  <strong>
                    {t(readOnly ? "sftp.openText" : "sftp.edit")} · <bdi>{draft.name}</bdi>
                  </strong>
                  <small>
                    UTF-8 · {draft.crlf ? "CRLF" : "LF"} · {size(body.length)} / 256 KiB
                  </small>
                </div>
                <textarea
                  className="ft-text"
                  aria-label={t(readOnly ? "sftp.openText" : "sftp.edit")}
                  spellCheck={false}
                  autoCapitalize="off"
                  autoCorrect="off"
                  value={draft.text}
                  readOnly={readOnly}
                  disabled={disabled}
                  onChange={(e) => setDraft({ ...draft, text: e.target.value })}
                />
                <div className="svc-actions">
                  <button type="button" className="btn btn-sm" disabled={disabled} onClick={() => setDraft(undefined)}>
                    {t("common.cancel")}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={readOnly || disabled || draft.original === draft.text || body.length > 262144}
                    onClick={() =>
                      void run({ action: "edit", dir, name: draft.name, base: draft.base, data: encode(body.buffer) })
                    }
                  >
                    {t("sftp.review")}
                  </button>
                </div>
              </div>
            )}
            {editing && (
              <div className="svc-confirm">
                <label>
                  {t(`sftp.${editing.action}`)}
                  <input className="input" value={name} maxLength={255} onChange={(e) => setName(e.target.value)} />
                </label>
                <div className="svc-actions">
                  <button className="btn btn-sm" type="button" onClick={() => setEditing(undefined)}>
                    {t("common.cancel")}
                  </button>
                  <button
                    className="btn btn-sm"
                    type="button"
                    disabled={
                      disabled || !name.trim() || name === editing.from || name.startsWith(".") || /[\/\\]/.test(name)
                    }
                    onClick={() =>
                      void run(
                        editing.from
                          ? { dir, action: "rename", name: editing.from, dest: name }
                          : { dir, action: "mkdir", name },
                      )
                    }
                  >
                    {t("sftp.review")}
                  </button>
                </div>
              </div>
            )}
            {review && (
              <div role="alert" className="svc-confirm">
                <strong>
                  {t("sftp.review")} · {device.alias} ({device.address})
                </strong>
                <p>
                  {t(
                    `sftp.${review.q.action === "open" ? "openText" : review.q.action === "list" ? "open" : review.q.action === "download" ? "open" : review.q.action}`,
                  )}{" "}
                  ·{" "}
                  <bdi>
                    {root?.path ?? "~"}/{dir && dir + "/"}
                    {review.q.name}
                  </bdi>
                  {review.q.dest && (
                    <>
                      {" "}
                      → <bdi>{review.q.dest}</bdi>
                    </>
                  )}
                  {review.time !== undefined &&
                    " · " + new Date(review.time * 1000).toLocaleString() + " · " + review.q.backup?.slice(17, 25)}
                  {review.before !== undefined && " · " + size(review.before)}
                  {review.bytes !== undefined && (review.before === undefined ? " · " : " → ") + size(review.bytes)}
                </p>
                {draft && (
                  <div className="ft-diff">
                    <pre>
                      <strong>− {t("sftp.before")}</strong>
                      {"\n"}
                      {draft.original}
                    </pre>
                    <pre>
                      <strong>+ {t("sftp.after")}</strong>
                      {"\n"}
                      {draft.text}
                    </pre>
                  </div>
                )}
                {review.before !== undefined && (
                  <p className="ft-warn">
                    {review.q.action !== "delete" && review.q.action !== "overwrite" && t("sftp.overwrite") + " · "}
                    {t("sftp.archive")}
                  </p>
                )}
                <p>{t("sftp.confirm")}</p>
                <button type="button" className="btn btn-sm" onClick={() => setReview(undefined)}>
                  {t("common.cancel")}
                </button>{" "}
                <button type="button" className="btn btn-sm" disabled={disabled} onClick={() => void run(review.q)}>
                  {t("svc.confirm")}
                </button>
              </div>
            )}
          </div>
          {listing.limited && <p className="hint">{t("sftp.limited")}</p>}
          <input
            type="search"
            className="input"
            aria-label={t("mon.filter")}
            placeholder={t("mon.filter")}
            value={search}
            disabled={hold}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
          />
          <div className="ft-screen" key={dir}>
            {!rows.length && <p>{t("common.empty")}</p>}
            {rows.slice(page * 10, page * 10 + 10).map((row) => (
              <div className="ft-entry" key={row.name}>
                <Glyph folder={row.kind === "folder"} />
                <div>
                  {row.kind === "folder" ? (
                    <button
                      type="button"
                      disabled={hold}
                      onClick={() => void run(list(dir ? dir + "/" + row.name : row.name))}
                    >
                      <bdi>{row.name}</bdi> ›
                    </button>
                  ) : (
                    <bdi>{row.name}</bdi>
                  )}
                  <small>
                    {row.kind === "file" ? size(row.size) : row.kind === "blocked" ? t("sftp.blocked") : "DIR"}{" "}
                    {row.modified > 0 && " · " + new Date(row.modified * 1000).toLocaleString()}
                  </small>
                </div>
                {row.kind === "file" &&
                  (row.size > limit ? (
                    <span>{t("sftp.large")}</span>
                  ) : (
                    <div className="svc-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={hold}
                        onClick={() => void run({ action: "download", name: row.name, dir })}
                      >
                        {t("files.download")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={readOnly || hold}
                        onClick={() => edit(row.name)}
                      >
                        {t("sftp.rename")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={hold || row.size > 262144}
                        onClick={() => void run({ action: "open", name: row.name, dir })}
                      >
                        {t(readOnly ? "sftp.openText" : "sftp.edit")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm ft-warn"
                        disabled={readOnly || hold}
                        onClick={() => void run({ action: "delete", name: row.name, dir })}
                      >
                        {t("sftp.delete")}
                      </button>
                    </div>
                  ))}
              </div>
            ))}
          </div>
          {rows.length > 10 && (
            <div className="svc-head">
              <button type="button" className="btn btn-sm" disabled={!page || hold} onClick={() => setPage(page - 1)}>
                {t("module.prev")}
              </button>
              {page + 1} / {Math.ceil(rows.length / 10)}
              <button
                type="button"
                className="btn btn-sm"
                disabled={hold || (page + 1) * 10 >= rows.length}
                onClick={() => setPage(page + 1)}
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
