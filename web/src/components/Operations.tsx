import { useState, useRef, useEffect } from "react";
import { deviceCommand, fetchLocalDeviceDetail } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";
import "./commands.css";

type Reply = Awaited<ReturnType<typeof deviceCommand>>;
type Target = {
  device: OnboardDevice;
  version: string;
  rows: NonNullable<Reply["commands"]>;
  choice: string;
  review?: Reply;
  result?: string;
};
const identity = (d: OnboardDevice) =>
  JSON.stringify([
    d.id,
    d.code,
    d.address,
    d.port,
    d.username,
    d.hostKeyFingerprint,
    d.alias,
  ]);

export function Batch({
  devices,
  disabled,
}: {
  devices: OnboardDevice[];
  disabled: boolean;
}) {
  const t = useT();
  const [open, toggle] = useState(false);
  const [items, set] = useState<Target[]>([]);
  const [phase, stage] = useState<"select" | "review" | "run" | "done">(
    "select",
  );
  const [pending, wait] = useState(false);
  const [error, report] = useState("");
  const lock = useRef(false);
  const cancel = useRef(false);
  const available = devices.filter(
    (d) =>
      d.adoption === "managed" &&
      d.protocol === "ssh" &&
      d.osFamily === "linux" &&
      !d.paused,
  );
  const stale = items.some(
    (x) => !available.some((d) => identity(d) === identity(x.device)),
  );
  useEffect(() => {
    if (disabled || stale) cancel.current = true;
    return () => {
      cancel.current = true;
    };
  }, [disabled, stale]);
  function reset() {
    set([]);
    report("");
    stage("select");
  }
  async function task(fn: () => Promise<void>) {
    if (lock.current || disabled) return;
    lock.current = true;
    wait(true);
    report("");
    try {
      await fn();
    } catch {
      report(t("batch.error"));
    } finally {
      lock.current = false;
      wait(false);
    }
  }
  async function choose(device: OnboardDevice) {
    if (items.some((x) => x.device.id === device.id)) {
      set(items.filter((x) => x.device.id !== device.id));
      return;
    }
    const detail = await fetchLocalDeviceDetail(device.id);
    const version = detail.inspection?.version;
    if (!version || identity(detail.device) !== identity(device)) throw Error();
    const { commands } = await deviceCommand(device.id, {
      version,
      action: "list",
    });
    if (!commands?.length) {
      report(t("batch.empty"));
      return;
    }
    set([...items, { device, version, rows: commands, choice: "" }]);
  }
  async function preview() {
    const next: Target[] = [];
    for (const item of items) {
      const row = item.rows.find((r) => r.revision === item.choice);
      if (!row) throw Error();
      const review = await deviceCommand(item.device.id, {
        version: item.version,
        action: "preview",
        id: row.id,
        revision: row.revision,
      });
      if (
        !review.token ||
        review.command?.text !== row.text ||
        review.code !== item.device.code
      )
        throw Error();
      next.push({ ...item, review });
    }
    set(next);
    stage("review");
  }
  async function run() {
    cancel.current = false;
    stage("run");
    const next = items.map((x) => ({ ...x, result: t("batch.skip") }));
    for (const x of next) {
      if (cancel.current) break;
      x.result = t("svc.working");
      set([...next]);
      try {
        const { data, auditWritten, ok } = await deviceCommand(x.device.id, {
          action: "run",
          version: x.version,
          id: x.review?.command?.id,
          revision: x.choice,
          token: x.review?.token,
        });
        if (!data || !auditWritten) throw Error();
        x.result =
          "EXIT " +
          data.exitCode +
          "\n" +
          data.output +
          (data.truncated ? " …" : "");
        if (!ok || data.exitCode !== 0) cancel.current = true;
      } catch {
        x.result = t("svc.unknown");
        cancel.current = true;
      }
      set([...next]);
    }
    stage("done");
  }
  if (!available.length && !open) return null;
  return (
    <section className="ht-commands ht-batch">
      <button
        type="button"
        className="btn btn-sm"
        disabled={pending}
        aria-expanded={open}
        onClick={() => {
          reset();
          toggle(!open);
        }}
      >
        {t("batch.title")} {open ? "−" : "+"}
      </button>
      {open && (
        <>
          <p className="hint">{t("batch.help")}</p>
          {phase === "select" && (
            <fieldset disabled={pending || disabled || stale}>
              {available.map((d) => {
                const x = items.find((i) => i.device.id === d.id);
                return (
                  <div key={d.id} className="cmd-row">
                    <label>
                      <input
                        type="checkbox"
                        checked={!!x}
                        disabled={!x && items.length >= 5}
                        onChange={() => task(() => choose(d))}
                      />{" "}
                      <bdi>{d.alias || d.code}</bdi> · {d.address}:{d.port}
                    </label>
                    {x && (
                      <select
                        className="input"
                        aria-label={d.code}
                        value={x.choice}
                        onChange={(e) =>
                          set(
                            items.map((i) =>
                              i === x ? { ...x, choice: e.target.value } : i,
                            ),
                          )
                        }
                      >
                        <option value="">—</option>
                        {x.rows.map((r) => (
                          <option key={r.revision} value={r.revision}>
                            {r.id} · {r.text}
                          </option>
                        ))}
                      </select>
                    )}
                  </div>
                );
              })}
            </fieldset>
          )}
          {phase !== "select" &&
            items.map((x) => (
              <div className="cmd-review" key={x.device.id}>
                <strong>
                  {x.device.code} · {x.review?.target}
                </strong>
                <pre>{x.review?.command?.text}</pre>
                <pre role="status">{x.result}</pre>
              </div>
            ))}
          {phase === "review" && <p>{t("sftp.confirm")}</p>}
          {(stale || error) && (
            <p role="alert">{stale ? t("batch.error") : error}</p>
          )}
          <div className="btn-row">
            {phase === "run" ? (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  cancel.current = true;
                }}
              >
                {t("batch.stop")}
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-sm"
                disabled={pending}
                onClick={() => {
                  reset();
                  if (phase === "done") toggle(false);
                }}
              >
                {t(phase === "done" ? "common.close" : "common.cancel")}
              </button>
            )}
            {(phase === "select" || phase === "review") && (
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={
                  disabled ||
                  pending ||
                  stale ||
                  !items.length ||
                  items.some((x) => !x.choice)
                }
                onClick={() => task(phase === "select" ? preview : run)}
              >
                {t(phase === "select" ? "cmd.run" : "svc.confirm")} ·{" "}
                {items.length}
              </button>
            )}
          </div>
        </>
      )}
    </section>
  );
}

export function Power({
  device,
  version,
  disabled,
}: {
  device: OnboardDevice;
  version: string;
  disabled: boolean;
}) {
  const t = useT();
  const [review, set] = useState<{ id: string; reply: Reply }>();
  const [text, type] = useState("");
  const [message, report] = useState("");
  const [pending, wait] = useState(false);
  const lock = useRef(false);
  const phrase = review?.id + " " + review?.reply.code;
  async function send(id: string, run = false) {
    if (lock.current || disabled) return;
    lock.current = true;
    wait(true);
    report("");
    set(undefined);
    type("");
    try {
      const reply = await deviceCommand(device.id, {
        version,
        id,
        action: run ? "power-run" : "power-preview",
        token: run ? review?.reply.token : undefined,
        confirm: run ? text : undefined,
      });
      if (run)
        report(
          reply.data && reply.auditWritten
            ? "EXIT " + reply.data.exitCode + " · " + t("power.check")
            : t("svc.unknown"),
        );
      else if (reply.token && reply.code) set({ id, reply });
      else throw Error();
    } catch {
      report(t(run ? "svc.unknown" : "batch.error"));
    } finally {
      lock.current = false;
      wait(false);
    }
  }
  return (
    <section className="wizard-block ht-commands">
      <div className="svc-head">
        <h4 className="block-title">{t("power.title")}</h4>
        <div className="btn-row">
          {(["reboot", "poweroff"] as const).map((op) => (
            <button
              key={op}
              className="btn btn-sm"
              type="button"
              disabled={disabled || pending || !!review}
              onClick={() => send(op)}
            >
              {t(op === "reboot" ? "power.restart" : "power.off")}
            </button>
          ))}
        </div>
      </div>
      {review && (
        <div className="cmd-review">
          <strong>{review.reply.target}</strong>
          <pre>{review.reply.command?.text}</pre>
          <p>{t("sftp.confirm")}</p>
          <label className="field">
            {t("power.warn")} <code>{phrase}</code>
            <input
              className="input"
              autoComplete="off"
              spellCheck={false}
              value={text}
              onChange={(e) => type(e.target.value)}
            />
          </label>
          <div className="btn-row">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                set(undefined);
                type("");
              }}
            >
              {t("common.cancel")}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={disabled || pending || text !== phrase}
              onClick={() => send(review.id, true)}
            >
              {t("svc.confirm")}
            </button>
          </div>
        </div>
      )}
      {(pending || message) && (
        <p role="status">{pending ? t("svc.working") : message}</p>
      )}
    </section>
  );
}
