import { useState } from "react";
import { deviceCommand, fetchLocalFiles } from "../api";
import type { OnboardDevice } from "../types";
import { useT } from "../i18n";

type Option = {
  ref: string;
  label: string;
  registration?: string;
  exact?: string;
};
type Kind = "scheduled_command" | "configuration_snapshot";
export type PlanSource = {
  operation: Kind;
  confirm: string;
  ref: string;
  registration?: string;
  exact?: string;
};
const commands = [
  "/usr/bin/uptime",
  "/usr/bin/uname -a",
  "/usr/bin/df -h",
  "/usr/bin/free -m",
];
export function PlanInput({
  device,
  invalid,
  interval,
  submit,
}: {
  device?: OnboardDevice;
  invalid: boolean;
  interval: (n: number) => void;
  submit: (v: PlanSource) => void;
}) {
  const t = useT();
  const [busy, wait] = useState(false);
  const [failed, error] = useState(false);
  const [kind, choose] = useState<Kind>();
  const [options, set] = useState<Option[]>([]);
  const [ref, pick] = useState("");
  const [word, type] = useState("");
  const entry = options.find((o) => o.ref === ref);
  async function load(k: Kind) {
    if (!device || busy) return;
    wait(true);
    error(false);
    choose(k);
    set([]);
    pick("");
    type("");
    interval(k === "configuration_snapshot" ? 10080 : 1440);
    try {
      if (k === "configuration_snapshot") {
        const files = await fetchLocalFiles();
        set(
          files
            .filter((f) => f.deviceId === device.id)
            .map((f) => ({
              ref: f.fileRef,
              label: f.label + " · " + (f.path || f.fileRef),
            })),
        );
      } else {
        const rows = await deviceCommand(device.id, {
          action: "list",
          version: device.inspectionCard!.version,
        });
        set(
          (rows.commands ?? [])
            .filter((c) => commands.includes(c.text))
            .map((c) => ({
              ref: c.id,
              label: c.text,
              exact: c.text,
              registration: c.revision,
            })),
        );
      }
    } catch {
      error(true);
    } finally {
      wait(false);
    }
  }
  const confirm = device?.code + " " + ref;
  const title = t(
    kind === "scheduled_command" ? "plans.command" : "plans.backup",
  );
  return (
    <div className="stack plan-extra">
      <p className="hint">{t("plans.single")}</p>
      <div className="filter-bar">
        <button
          type="button"
          className="btn btn-sm"
          disabled={!device || busy}
          onClick={() => void load("configuration_snapshot")}
        >
          {t("plans.backup")} · {t("plans.weekly")}
        </button>
        <button
          type="button"
          className="btn btn-sm"
          disabled={!device || busy}
          onClick={() => void load("scheduled_command")}
        >
          {t("plans.command")} · {t("plans.daily")}
        </button>
      </div>
      {kind && device && (
        <>
          <p className="hint">
            {kind === "scheduled_command"
              ? commands.join(" · ")
              : t("plans.latest")}
          </p>
          {failed && <p role="alert">{t("batch.error")}</p>}
          {!busy && !failed && options.length === 0 && (
            <p>
              {t(kind === "scheduled_command" ? "batch.empty" : "files.sub")}
            </p>
          )}
          {options.length > 0 && (
            <select
              className="select"
              aria-label={title}
              value={ref}
              onChange={(e) => {
                pick(e.target.value);
                type("");
              }}
            >
              <option value="">—</option>
              {options.map((o) => (
                <option value={o.ref} key={o.ref}>
                  {o.ref} · {o.label}
                </option>
              ))}
            </select>
          )}
          {entry && (
            <>
              <strong>
                {device.username}@{device.address}:{device.port} · {entry.label}
              </strong>
              <label>
                {t("plans.consent")} <code>{confirm}</code>
                <input
                  className="input"
                  value={word}
                  autoComplete="off"
                  onChange={(e) => type(e.target.value)}
                />
              </label>
              <button
                type="button"
                className="btn btn-primary"
                disabled={word !== confirm || invalid}
                onClick={() => {
                  type("");
                  submit({
                    operation: kind,
                    confirm,
                    ref,
                    registration: entry.registration,
                    exact: entry.exact,
                  });
                }}
              >
                {title} · {t("plans.authorize")}
              </button>
            </>
          )}
        </>
      )}
    </div>
  );
}
