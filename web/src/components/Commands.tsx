import { Power } from "./Operations";
import { useState, useRef } from "react";
import { deviceCommand } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";
import "./commands.css";
type Row = { id: string; text: string; revision: string };
type Response = Awaited<ReturnType<typeof deviceCommand>>;
export default function Commands({
  device,
  version,
  busy,
}: {
  device: OnboardDevice;
  version: string;
  busy: boolean;
}) {
  const t = useT();
  const [rows, setRows] = useState<Row[]>();
  const [name, setName] = useState("");
  const [text, setText] = useState("");
  const [reply, setReply] = useState<Response>();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const lock = useRef(false);
  async function submit(action: string, row?: Partial<Row>) {
    if (busy || lock.current) return;
    lock.current = true;
    setPending(true);
    setError("");
    setReply(undefined);
    try {
      const res = await deviceCommand(device.id, {
        version,
        action,
        ...row,
        token: action === "run" ? reply?.token : undefined,
      });
      if (res.commands) setRows(res.commands);
      if (action === "add") {
        setName("");
        setText("");
      }
      if (action === "run" && !res.data) setError(t("svc.unknown"));
      setReply(res);
    } catch {
      setError(t(action === "run" ? "svc.unknown" : "cmd.failed"));
    } finally {
      lock.current = false;
      setPending(false);
    }
  }
  return (
    <>
      <Power
        device={device}
        version={version}
        disabled={busy || pending || !!reply?.token}
      />
      <section className="wizard-block ht-commands">
        <div className="svc-head">
          <h4 className="block-title">{t("code.command_run")}</h4>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || pending}
            onClick={() => {
              if (rows) {
                setRows(undefined);
                setReply(undefined);
                setError("");
                setText("");
                setName("");
              } else void submit("list");
            }}
          >
            {t(rows ? "common.close" : "cmd.manage")}
          </button>
        </div>
        {rows && (
          <>
            <p className="hint">{t("cmd.help")}</p>
            <fieldset disabled={busy || pending || !!reply?.token}>
              <div className="cmd-grid">
                <label className="field">
                  {t("cmd.id")}
                  <input
                    value={name}
                    autoComplete="off"
                    maxLength={32}
                    placeholder="check-uptime"
                    onChange={(e) => setName(e.target.value)}
                  />
                </label>
                <label className="field">
                  {t("cmd.text")}
                  <input
                    value={text}
                    autoComplete="off"
                    spellCheck={false}
                    maxLength={512}
                    placeholder="uptime"
                    onChange={(e) => setText(e.target.value)}
                  />
                </label>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!name || !text || rows.length >= 32}
                  onClick={() => submit("add", { id: name, text })}
                >
                  {t("cmd.add")}
                </button>
              </div>
              {rows.map((row) => (
                <div className="cmd-row" key={row.revision}>
                  <div>
                    <strong>{row.id}</strong>
                    <pre>{row.text}</pre>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => submit("preview", row)}
                  >
                    {t("cmd.run")}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => submit("remove", row)}
                  >
                    {t("files.delete")}
                  </button>
                </div>
              ))}
            </fieldset>
            {reply?.token && (
              <div className="cmd-review">
                <strong>{reply.target}</strong>
                <pre>{reply.command?.text}</pre>
                <p>{t("sftp.confirm")}</p>
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setReply(undefined)}
                  >
                    {t("common.cancel")}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy || pending}
                    onClick={() => submit("run", reply.command)}
                  >
                    {t("svc.confirm")}
                  </button>
                </div>
              </div>
            )}
            {reply?.data && (
              <div className="cmd-review" role="status">
                <strong>
                  EXIT {reply.data.exitCode}
                  {reply.data.truncated ? " · …" : ""}
                </strong>
                <pre>{reply.data.output}</pre>
              </div>
            )}
          </>
        )}
        {error && <p role="alert">{error}</p>}
        {pending && <p role="status">{t("svc.working")}</p>}
      </section>
    </>
  );
}
