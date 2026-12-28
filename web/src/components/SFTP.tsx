import { useEffect, useRef, useState } from "react";
import { transfer, type Transfer, type RemoteEntry } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";
import "./sftp.css";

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
  const [review, setReview] = useState<{ q: Transfer; bytes?: number }>();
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
  const disabled = busy || working;
  const list = (folder: string): Transfer => ({ action: "list", dir: folder });
  function clear() {
    setListing(undefined);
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
          const result = await transfer(device.id, version, q);
          if (!mounted.current) return;
          if (result.outcome === "preview" && result.token) {
            setReview({ q: { ...q, confirm: result.token }, bytes: file?.size });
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
          if (q.action === "download" && q.name) {
            save(q.name, result.data ?? "");
            return;
          }
          let next = result;
          if (q.confirm) {
            setListing(undefined);
            setMessage(t("sftp.done"));
            next = (await transfer(device.id, version, list(q.dir)).catch(() => undefined)) ?? { outcome: "failed" };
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
  const hold = disabled || !!review || !!editing;
  return (
    <section className="wizard-block transfer" aria-busy={working}>
      <div className="svc-head">
        <h4 className="block-title">{t("sftp.title")}</h4>
        <bdi>HT–84 / SFTP</bdi>
      </div>
      <p className="hint">{t("sftp.scope")}</p>
      <div className="svc-actions">
        <button type="button" className="btn btn-sm" disabled={hold} onClick={() => void run(list(dir))}>
          {working ? t("svc.working") : listing ? t("topbar.refresh") : t("sftp.open")}
        </button>
        {listing && (
          <>
            <button type="button" className="btn btn-sm" disabled={hold} onClick={() => input.current?.click()}>
              ↑ {t("sftp.upload")}
            </button>
            <input
              type="file"
              hidden
              ref={input}
              aria-label={t("sftp.upload")}
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = "";
                if (file) void run({ action: "upload", dir, name: file.name }, file);
              }}
            />
            <button type="button" className="btn btn-sm" disabled={hold} onClick={() => edit()}>
              ＋ {t("sftp.mkdir")}
            </button>
            <button type="button" className="btn btn-sm" disabled={disabled} onClick={clear}>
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
              {t("sftp.home")}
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
                  `sftp.${review.q.action === "mkdir" ? "mkdir" : review.q.action === "rename" ? "rename" : "upload"}`,
                )}{" "}
                ·{" "}
                <bdi>
                  ~/{dir && dir + "/"}
                  {review.q.name}
                </bdi>
                {review.q.dest && (
                  <>
                    {" "}
                    → <bdi>{review.q.dest}</bdi>
                  </>
                )}
                {review.bytes !== undefined && " · " + size(review.bytes)}
              </p>
              <p>{t("sftp.confirm")}</p>
              <button type="button" className="btn btn-sm" onClick={() => setReview(undefined)}>
                {t("common.cancel")}
              </button>{" "}
              <button type="button" className="btn btn-sm" disabled={disabled} onClick={() => void run(review.q)}>
                {t("svc.confirm")}
              </button>
            </div>
          )}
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
                      <button type="button" className="btn btn-sm" disabled={hold} onClick={() => edit(row.name)}>
                        {t("sftp.rename")}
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
