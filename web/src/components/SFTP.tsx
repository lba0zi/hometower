import { useEffect, useRef, useState } from "react";
import { transfer, type Transfer, type RemoteVersion, type RemoteEntry } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";
import "./sftp.css";
import ConfigEditor, { validConfig } from "./ConfigEditor";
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
  const desktop = device.osFamily === "macos" || device.osFamily === "windows";
  const [listing, setListing] = useState<{ dir: string; rows: RemoteEntry[]; limited: boolean; stale?: boolean }>();
  const [editing, setEditing] = useState<{ action: "mkdir" | "rename" | "copy" | "move"; from: string }>();
  const [name, setName] = useState("");
  const [keep, setKeep] = useState("5");
  const [days, setDays] = useState("30");
  const [versions, setVersions] = useState<RemoteVersion[]>();
  const [draft, setDraft] = useState<{ name: string; base: string; original: string; text: string; crlf: boolean }>();
  const dirty = !!draft && draft.original !== draft.text;
  useEffect(() => {
    if (!dirty) return;
    const guard = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = true;
    };
    window.addEventListener("beforeunload", guard);
    return () => window.removeEventListener("beforeunload", guard);
  }, [dirty]);
  const [selected, select] = useState<string[]>([]);
  const [saved, setSaved] = useState<string[]>([]);
  const [compare, setCompare] = useState<{ label: string; text: string }[]>([]);
  const [queue, setQueue] = useState<{ q: Transfer; file?: File }[]>([]);
  const [count, setCount] = useState(0);
  const folderInput = useRef<HTMLInputElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [review, setReview] = useState<{
    q: Transfer;
    prune?: RemoteVersion[];
    bytes?: number;
    before?: number;
    time?: number;
  }>();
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
  const send = (request: Transfer) => transfer(device.id, version, { ...request, rootId: root?.id }, device);
  const list = (folder: string): Transfer => ({ action: "list", dir: folder });
  function clear() {
    setSaved([]);
    select([]);
    setCompare([]);
    setQueue([]);
    setListing(undefined);
    setVersions(undefined);
    setDraft(undefined);
    setSearch("");
    setPage(0);
    setMessage("");
    setReview(undefined);
    setEditing(undefined);
  }
  async function run(q: Transfer, file?: File, queued = false) {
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
          if (mounted.current && file && q.action === "upload" && !q.confirm && result.outcome === "exists") {
            q = { ...q, action: "overwrite" };
            result = await send(q);
          }
          if (!mounted.current) return;
          if (result.outcome === "preview" && result.token) {
            setReview({
              q: { ...q, confirm: result.token },
              prune: q.action === "prune" ? result.versions : undefined,
              bytes: file?.size ?? (q.action === "upload" ? body?.length : q.action === "edit" || q.action === "restore" ? result.after : undefined),
              before: result.before,
              time: versions?.find((v) => v.id === q.backup)?.time,
            });
            return;
          }
          if (result.outcome !== "ok") {
            if (result.outcome === "unknown") setQueue([]);
            setMessage(
              result.outcome === "unknown"
                ? t("svc.unknown")
                : result.outcome === "preview"
                  ? t("sftp.failed")
                  : t(`sftp.${result.outcome}`),
            );
            return;
          }
          if (q.action === "prune" && !q.confirm) {
            setMessage(t("common.empty"));
            return;
          }
          if (q.action === "snapshot" && q.name && q.backup) {
            const text = new TextDecoder("utf-8", { fatal: true }).decode(
              Uint8Array.from(atob(result.data ?? ""), (c) => c.charCodeAt(0)),
            );
            const label = q.name + " · " + q.backup.slice(0, 8);
            setCompare((prev) => [...prev.slice(-1), { label, text }]);
            return;
          }
          if (q.action === "versions") {
            setCompare([]);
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
          if ((q.action === "download" || q.action === "archive") && q.name) {
            save(q.name + (q.action === "archive" ? ".zip" : ""), result.data ?? "");
            if (queued) setQueue((prev) => prev.slice(1));
            return;
          }
          let next = result;
          if (q.confirm) {
            if (queued) setQueue((prev) => prev.slice(1));
            setCompare([]);
            setListing(undefined);
            setVersions(undefined);
            setDraft(undefined);
            setMessage(t("sftp.done"));
            // A fresh desktop listing consumes its own owner code.
            if (desktop) {
              setListing({ dir, rows: [], limited: false, stale: true });
              select([]);
              setSearch("");
              setPage(0);
              return;
            }
            next = (await send(list(dir)).catch(() => undefined)) ?? { outcome: "failed" };
            if (next.outcome !== "ok") {
              setMessage(t("sftp.done") + " " + t("sftp.failed"));
              return;
            }
          }
          select([]);
          setListing({ dir: q.confirm ? dir : q.dir, rows: next.entries ?? [], limited: !!next.limited });
          setPage(0);
          setSearch("");
        } catch {
          if (q.confirm) setQueue([]);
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
  function uploads(files: File[]) {
    if (hold || readOnly || !listing || !files.length) return;
    const tasks: { q: Transfer; file?: File }[] = [];
    const folders = new Set<string>();
    for (const f of files) {
      if (f.size > limit) {
        setMessage(t("sftp.large"));
        return;
      }
      const seg = (f.webkitRelativePath || f.name).split("/");
      if (seg.some((n) => !n || n.startsWith(".") || n.includes("\\"))) {
        setMessage(t("sftp.blocked"));
        return;
      }
      let d = dir;
      const name = seg.pop();
      for (const part of seg) {
        const dest = d ? d + "/" + part : part;
        if (!folders.has(dest)) {
          tasks.push({ q: { action: "mkdir", dir: d, name: part } });
          folders.add(dest);
        }
        d = dest;
      }
      tasks.push({ q: { action: "upload", name, dir: d }, file: f });
      if (tasks.length > 1000) {
        setMessage(t("sftp.limited"));
        return;
      }
    }
    if (tasks.length === 1 && tasks[0]) void run(tasks[0].q, tasks[0].file);
    else {
      setQueue(tasks);
      setCount(tasks.length);
    }
  }
  function edit(from = "", action: "rename" | "copy" | "move" = "rename") {
    setName(action === "rename" || !dir ? from : dir + "/" + from);
    setEditing({ from, action: from ? action : "mkdir" });
    setMessage("");
  }
  const hold = disabled || queue.length > 0 || !!review || !!editing || !!draft || !!versions;
  const body = draft
    ? new TextEncoder().encode(draft.crlf ? draft.text.replaceAll("\n", "\r\n") : draft.text)
    : undefined;
  return (
    <section
      className="wizard-block transfer"
      aria-busy={working}
      onDragOver={(e) => {
        e.preventDefault();
        e.dataTransfer.dropEffect = hold || readOnly || !listing ? "none" : "copy";
      }}
      onDrop={(e) => {
        e.preventDefault();
        uploads(Array.from(e.dataTransfer.files));
      }}
    >
      <div className="svc-head">
        <h4 className="block-title">{t("sftp.title")}</h4>
        <bdi>HT–84 / SFTP</bdi>
      </div>
      <p className="hint">{t(desktop ? "m7desktop.files" : "sftp.scope")}</p>
      {!desktop && <DirectoryPicker
        id={device.id}
        version={version}
        disabled={hold}
        active={root}
        lock={setChanging}
        select={(next) => {
          clear();
          setRoot(next);
        }}
      />}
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
              multiple
              disabled={hold || readOnly}
              hidden
              ref={input}
              aria-label={t("sftp.upload")}
              onChange={(e) => {
                const files = Array.from(e.target.files ?? []);
                e.target.value = "";
                uploads(files);
              }}
            />
            <button
              type="button"
              className="btn btn-sm"
              disabled={hold || readOnly}
              onClick={() => folderInput.current?.click()}
            >
              ↑ DIR
            </button>
            <input
              hidden
              type="file"
              multiple
              {...{ webkitdirectory: "" }}
              ref={folderInput}
              disabled={hold || readOnly}
              onChange={(e) => {
                const files = Array.from(e.target.files ?? []);
                e.target.value = "";
                uploads(files);
              }}
            />
            {desktop && <button type="button" className="btn btn-sm" disabled={hold}
              onClick={() => { setMessage(""); setDraft({ name: "", base: "", original: "", text: "", crlf: device.osFamily === "windows" }); }}>
              ＋ {t("m7desktop.create")}
            </button>}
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
      {listing && <p className="hint">{t("m3.zipHint")}</p>}
      {listing && selected.length > 0 && !queue.length && (
        <div className="svc-actions">
          <button
            type="button"
            className="btn btn-sm"
            disabled={hold}
            onClick={() => {
              setQueue(selected.map((name) => ({ q: { action: "download", name, dir } })));
              setCount(selected.length);
            }}
          >
            {t("files.download")} ({selected.length})
          </button>
          <button type="button" className="btn btn-sm" disabled={hold} onClick={() => select([])}>
            {t("common.cancel")}
          </button>
        </div>
      )}
      {queue[0] && (
        <div className="svc-actions">
          <strong>
            {t("m3.queue")} {count - queue.length + 1}/{count}
          </strong>
          <progress value={count - queue.length} max={count} />
          <bdi>
            {queue[0].q.dir}/{queue[0].q.name}
          </bdi>
          <button
            type="button"
            className="btn btn-sm"
            disabled={disabled || !!review}
            onClick={() => {
              const item = queue[0];
              if (item) void run(item.q, item.file, true);
            }}
          >
            {queue[0].q.action === "download" ? t("files.download") : t("sftp.review")}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={disabled}
            onClick={() => {
              setQueue([]);
              setReview(undefined);
            }}
          >
            {t("common.cancel")}
          </button>
        </div>
      )}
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
            {dir && (
              <button
                type="button"
                aria-pressed={saved.includes(dir)}
                disabled={hold}
                onClick={() =>
                  setSaved(saved.includes(dir) ? saved.filter((s) => s !== dir) : [dir, ...saved].slice(0, 12))
                }
              >
                {saved.includes(dir) ? "★" : "☆"}{" "}
              </button>
            )}
          </div>
          {saved.length > 0 && (
            <div className="svc-actions">
              {saved.map((d) => (
                <button
                  type="button"
                  className="btn btn-sm"
                  key={d}
                  disabled={hold || d === dir}
                  onClick={() => void run(list(d))}
                >
                  ★ <bdi>{d}</bdi>
                </button>
              ))}
            </div>
          )}
          <div ref={panel} className="ft-panel">
            {!review && versions && (
              <div className="svc-confirm">
                <div className="svc-head">
                  <strong>
                    {t("sftp.versions")} · {versions.length} · {size(versions.reduce((n, v) => n + v.size, 0))}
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
                {!readOnly && versions.some((v) => v.source) && (
                  <div className="svc-actions ft-tools">
                    <label>
                      {t("m3.keep")}{" "}
                      <input
                        className="input"
                        type="number"
                        min={1}
                        max={1000}
                        value={keep}
                        onChange={(e) => setKeep(e.target.value)}
                      />
                    </label>
                    <label>
                      {t("m3.days")}{" "}
                      <input
                        className="input"
                        type="number"
                        min={1}
                        max={3650}
                        value={days}
                        onChange={(e) => setDays(e.target.value)}
                      />
                    </label>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={
                        disabled ||
                        !Number.isInteger(+keep) ||
                        +keep < 1 ||
                        +keep > 1000 ||
                        !Number.isInteger(+days) ||
                        +days < 1 ||
                        +days > 3650
                      }
                      onClick={() => void run({ action: "prune", dir, keep: +keep, days: +days })}
                    >
                      {t("vault.preview")} · {t("sftp.prune")}
                    </button>
                  </div>
                )}
                {compare.length > 0 && (
                  <div className="ft-diff">
                    {compare.map((v, i) => (
                      <pre key={i}>
                        <strong>{v.label}</strong>
                        {"\n"}
                        {v.text}
                      </pre>
                    ))}
                  </div>
                )}
                <div className="ft-screen">
                  {!versions.length && <p>{t("common.empty")}</p>}
                  {versions.map((v) => (
                    <div className="ft-entry" key={v.id}>
                      <Glyph folder={false} />
                      <div>
                        <bdi>{v.name}</bdi>
                        <small>
                          {new Date(v.time * 1000).toLocaleString()} · {size(v.size)} · {v.id.slice(17, 25)} ·{" "}
                          {v.source ? "AES-GCM · " + t(`sftp.${v.source}`) : "v1"}
                        </small>
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={disabled || v.size > 262144 + (v.source ? 28 : 0)}
                        onClick={() => void run({ action: "snapshot", dir, name: v.name, backup: v.id })}
                      >
                        {t("sftp.snapshot")}
                      </button>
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
                  {draft.base ? (
                    <strong>{t(readOnly ? "sftp.openText" : "sftp.edit")} · <bdi>{draft.name}</bdi></strong>
                  ) : (
                    <label>{t("m7desktop.create")}
                      <input className="input" maxLength={159} disabled={disabled} value={draft.name}
                        onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
                    </label>
                  )}
                  <small>
                    UTF-8 · {draft.crlf ? "CRLF" : "LF"} · {size(body.length)} / 256 KiB
                  </small>
                </div>
                <ConfigEditor
                  name={draft.name}
                  text={draft.text}
                  readOnly={!!readOnly}
                  disabled={disabled}
                  change={(text) => setDraft({ ...draft, text })}
                />
                <div className="svc-actions">
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={disabled}
                    onClick={() => {
                      if (!dirty || window.confirm(t("m3.discard"))) setDraft(undefined);
                    }}
                  >
                    {t("common.cancel")}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={
                      readOnly ||
                      disabled ||
                      (draft.base ? draft.original === draft.text : !draft.name.trim() || draft.name.startsWith(".") || /[/\\]/.test(draft.name)) ||
                      body.length > 262144 ||
                      !validConfig(draft.name, draft.text)
                    }
                    onClick={() =>
                      void run({ action: draft.base ? "edit" : "upload", dir, name: draft.name, base: draft.base || undefined, data: encode(body.buffer) })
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
                  {editing.action === "copy" ? t("common.copy") : t(`sftp.${editing.action}`)}
                  {(editing.action === "copy" || editing.action === "move") && (
                    <small>
                      {" "}
                      · {root?.path ?? "~"}/ · {t("m3.dest")}
                    </small>
                  )}
                  <input
                    className="input"
                    value={name}
                    maxLength={editing.action === "move" || editing.action === "copy" ? 2048 : 255}
                    onChange={(e) => setName(e.target.value)}
                  />
                </label>
                <div className="svc-actions">
                  <button className="btn btn-sm" type="button" onClick={() => setEditing(undefined)}>
                    {t("common.cancel")}
                  </button>
                  <button
                    className="btn btn-sm"
                    type="button"
                    disabled={
                      disabled ||
                      !name.trim() ||
                      name.includes("\\") ||
                      name.split("/").some((p) => !p || p.startsWith(".")) ||
                      ((editing.action === "mkdir" || editing.action === "rename") &&
                        (name.includes("/") || name === editing.from))
                    }
                    onClick={() =>
                      void run(
                        editing.from
                          ? { dir, action: editing.action, name: editing.from, dest: name }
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
                  {review.q.action === "copy"
                    ? t("common.copy")
                    : review.q.action === "archive"
                      ? t("m3.archiveZip")
                      : t(
                          `sftp.${review.q.action === "open" ? "openText" : review.q.action === "list" || review.q.action === "download" ? "open" : review.q.action}`,
                        )}{" "}
                  ·{" "}
                  <bdi>
                    {root?.path ?? "~"}/{review.q.dir && review.q.dir + "/"}
                    {review.q.name}
                  </bdi>
                  {review.q.dest && (
                    <>
                      {" "}
                      →{" "}
                      <bdi>
                        {root?.path ?? "~"}/{review.q.action === "rename" && dir ? dir + "/" : ""}
                        {review.q.dest}
                      </bdi>
                    </>
                  )}
                  {review.time !== undefined &&
                    " · " + new Date(review.time * 1000).toLocaleString() + " · " + review.q.backup?.slice(17, 25)}
                  {review.before !== undefined && " · " + size(review.before)}
                  {review.bytes !== undefined && (review.before === undefined ? " · " : " → ") + size(review.bytes)}
                </p>
                {review.prune && (
                  <ul className="ft-warn">
                    {review.prune.map((v) => (
                      <li key={v.id}>
                        <bdi>{v.name}</bdi> · {new Date(v.time * 1000).toLocaleString()} · {v.id.slice(17, 25)} ·{" "}
                        {size(v.size)}
                      </li>
                    ))}
                  </ul>
                )}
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
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={disabled}
                  onClick={() => void run(review.q, undefined, queue.length > 0)}
                >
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
            {!rows.length && <p>{t(listing.stale ? "m7desktop.refresh" : "common.empty")}</p>}
            {rows.slice(page * 10, page * 10 + 10).map((row) => (
              <div className="ft-entry" key={row.name}>
                {row.kind === "file" && row.size <= limit && (
                  <input
                    aria-label={row.name}
                    type="checkbox"
                    checked={selected.includes(row.name)}
                    disabled={hold}
                    onChange={(e) =>
                      select(e.target.checked ? [...selected, row.name] : selected.filter((s) => s !== row.name))
                    }
                  />
                )}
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
                    {row.mode && " · " + row.mode}
                    {row.modified > 0 && " · " + new Date(row.modified * 1000).toLocaleString()}
                  </small>
                </div>
                {row.kind === "folder" && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={hold}
                    onClick={() => void run({ action: "archive", name: row.name, dir })}
                  >
                    {t("m3.archiveZip")}
                  </button>
                )}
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
                        disabled={readOnly || hold}
                        onClick={() => edit(row.name, "copy")}
                      >
                        {t("common.copy")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={readOnly || hold}
                        onClick={() => edit(row.name, "move")}
                      >
                        {t("sftp.move")}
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
