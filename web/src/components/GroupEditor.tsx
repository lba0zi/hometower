import { useId, useState } from "react";
import type { GroupTarget } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";

export type MoveGroup = (targets: GroupTarget[], group: string) => Promise<number>;

export function GroupEditor({ devices, groups, move, disabled }: {
  devices: OnboardDevice[]; groups: string[]; move: MoveGroup; disabled: boolean;
}) {
  const t = useT();
  const list = useId();
  const [selected, select] = useState<OnboardDevice[]>([]);
  const [open, toggle] = useState(false);
  const [name, setName] = useState("");
  const [clear, setClear] = useState(false);
  const [saving, setSaving] = useState(false);
  const [message, report] = useState("");
  const eligible = devices.filter(d => d.adoption !== "revoked");
  const destination = clear ? "" : name.trim();
  const changed = selected.filter(d => (d.group ?? "") !== destination);
  // A hidden, removed or changed selection must be reviewed again.
  const stale = selected.some(d => !eligible.some(v => v.id === d.id && v.group === d.group &&
    v.alias === d.alias && v.address === d.address && v.port === d.port));
  const blocked = disabled || saving || stale || !changed.length || (!clear && !destination) ||
    [...destination].length > 80 || selected.length > 50;
  function reset() {
    select([]); setName(""); setClear(false); toggle(false);
  }
  async function save() {
    if (blocked) return;
    setSaving(true);
    report("");
    try {
      const count = await move(selected.map(d => ({ id: d.id, alias: d.alias, group: d.group ?? "" })), destination);
      reset();
      report(t("fleet.saved", { count }));
    } catch {
      report(t("fleet.error"));
    } finally {
      setSaving(false);
    }
  }
  return <section className="cm-batch">
    <button className="btn btn-sm" type="button" disabled={saving || (!open && (disabled || !eligible.length))}
      aria-expanded={open} onClick={() => { report(""); if (open) reset(); else toggle(true); }}>
      {t(open ? "common.cancel" : "fleet.batch")}
    </button>
    {open && <fieldset disabled={saving || disabled}>
      <legend>{t("fleet.batch")} · {selected.length}/50</legend>
      {stale ? <p role="alert">{t("fleet.stale")}</p> : <>
        <div className="cm-targets">
          {eligible.map(d => {
            const checked = selected.some(v => v.id === d.id);
            return <label key={d.id}>
              <input type="checkbox" checked={checked} disabled={!checked && selected.length >= 50}
                onChange={() => select(checked ? selected.filter(v => v.id !== d.id) : [...selected,d])}/>
              <span><bdi>{d.alias}</bdi> · <bdi>{d.group || t("fleet.none")}</bdi>
                <code>{d.address}:{d.port} · {d.code}</code></span>
            </label>;
          })}
        </div>
        <div className="btn-row">
          <label className="field">{t("disc.group")}
            <input className="input" list={list} value={name} disabled={clear} onChange={e => setName(e.target.value)} />
            <datalist id={list}>{groups.map(g => <option key={g} value={g} />)}</datalist>
          </label>
          <label><input type="checkbox" checked={clear} onChange={e => setClear(e.target.checked)} /> {t("fleet.clear")}</label>
        </div>
        {!!selected.length && (clear || destination) && <p className="cm-preview">
          {changed.map(d => <span key={d.id}><bdi>{d.alias}</bdi> · {d.code} · <bdi>{d.group || t("fleet.none")}</bdi> → <bdi>{destination || t("fleet.none")}</bdi></span>)}
        </p>}
        <button className="btn btn-primary" type="button" disabled={blocked} onClick={() => void save()}>
          {t("fleet.apply", { count: changed.length })}
        </button>
      </>}
    </fieldset>}
    <span role="status">{message}</span>
  </section>;
}
