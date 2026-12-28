import { useRef, useState } from "react";
import { fileRoots, type FileRoot } from "../api";
import { useT } from "../i18n";
type Props = {
  id: string;
  version: string;
  disabled: boolean;
  active?: FileRoot;
  select: (root?: FileRoot) => void;
  lock: (value: boolean) => void;
};
export default function DirectoryPicker({ id, version, disabled, active, select, lock }: Props) {
  const t = useT();
  const [roots, setRoots] = useState<FileRoot[]>();
  const [path, setPath] = useState("");
  const [writable, setWritable] = useState(false);
  const [review, setReview] = useState(false);
  const [failed, setFailed] = useState(false);
  const [pending, setPending] = useState(false);
  const guard = useRef(false);
  async function change(action: "list" | "add" | "remove", input: Partial<FileRoot> = {}) {
    if (guard.current || disabled) return;
    guard.current = true;
    setPending(true);
    lock(true);
    setFailed(false);
    try {
      const { directories } = await fileRoots(id, version, action, input);
      setRoots(directories);
      if (action === "add") {
        select(directories.find((r) => r.path === input.path));
        setPath("");
        setWritable(false);
      } else if (active && !directories.some((r) => r.id === active.id)) select();
    } catch {
      setFailed(true);
    } finally {
      setPending(false);
      lock(false);
      setReview(false);
      guard.current = false;
    }
  }
  const mode = (write: boolean) => t(write ? "dirs.write" : "dirs.read");
  return (
    <div className="ft-roots">
      <div className="svc-actions">
        <button
          type="button"
          className="btn btn-sm"
          aria-expanded={!!roots}
          disabled={disabled || pending}
          onClick={() => {
            if (roots) {
              setRoots(undefined);
              setFailed(false);
              setReview(false);
            } else void change("list");
          }}
        >
          {t("dirs.title")} {roots ? "−" : "+"}
        </button>
        <bdi>{active ? active.path + " · " + mode(active.writable) : t("sftp.home")}</bdi>
      </div>
      {roots && (
        <fieldset disabled={disabled || pending}>
          <p className="hint">{t("dirs.help")}</p>
          <div className="svc-actions">
            <button type="button" className="btn btn-sm" disabled={!active || review} onClick={() => select()}>
              {t("sftp.home")}
            </button>
            {roots.map((r) => (
              <button
                key={r.id}
                type="button"
                className="btn btn-sm"
                disabled={review || r.id === active?.id}
                onClick={() => select(r)}
              >
                <bdi>{r.path}</bdi> · {mode(r.writable)}
              </button>
            ))}
            {active && (
              <button
                type="button"
                disabled={review}
                className="btn btn-sm ft-warn"
                onClick={() => change("remove", { id: active.id })}
              >
                {t("dirs.remove")}
              </button>
            )}
          </div>
          {review ? (
            <div className="svc-confirm">
              <strong>
                {mode(writable)} · <bdi>{path}</bdi>
              </strong>
              <p>{t("dirs.confirm")}</p>
              <div className="svc-actions">
                <button type="button" className="btn btn-sm" onClick={() => setReview(false)}>
                  {t("common.cancel")}
                </button>
                <button type="button" className="btn btn-sm" onClick={() => change("add", { path, writable })}>
                  {t("dirs.add")}
                </button>
              </div>
            </div>
          ) : (
            <div className="svc-actions">
              <input
                className="input"
                aria-label={t("dirs.title")}
                placeholder="/srv/my-app/config"
                value={path}
                onChange={(e) => setPath(e.target.value)}
                autoComplete="off"
                spellCheck={false}
              />
              <select
                className="input"
                value={writable ? "rw" : "ro"}
                aria-label={t("dirs.read") + " / " + t("dirs.write")}
                onChange={(e) => setWritable(e.target.value === "rw")}
              >
                <option value="ro">{mode(false)}</option>
                <option value="rw">{mode(true)}</option>
              </select>
              <button
                className="btn btn-sm"
                type="button"
                disabled={!path.startsWith("/") || path === "/" || roots.length >= 16}
                onClick={() => setReview(true)}
              >
                {t("dirs.review")}
              </button>
            </div>
          )}
        </fieldset>
      )}
      {pending && <p role="status">{t("svc.working")}</p>}
      {failed && <p role="alert">{t("dirs.failed")}</p>}
    </div>
  );
}
