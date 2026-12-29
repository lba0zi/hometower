import { useEffect, useRef, useState } from "react";
import { ApiError, pairAndroid } from "../api";
import { useT } from "../i18n";
import type { Wizard } from "../types";

export function AndroidPairing({ guide, busy, onVerify }: {
  guide: Wizard;
  busy: boolean;
  onVerify?: () => Promise<void>;
}) {
  const t = useT();
  const pin = useRef<HTMLInputElement>(null);
  const attempt = useRef<AbortController | null>(null);
  const [port, setPort] = useState("");
  const [valid, setValid] = useState(false);
  const [state, setState] = useState<"ready" | "working" | "paired" | "failed" | "mismatch">("ready");
  useEffect(() => () => attempt.current?.abort(), []);

  const disabled = busy || state === "working" || state === "mismatch";
  const portOK = /^[0-9]{1,5}$/.test(port) && Number(port) > 0 && Number(port) <= 65535 && Number(port) !== guide.port;
  async function submit() {
    const field = pin.current;
    if (disabled || !portOK || !field || !/^[0-9]{6}$/.test(field.value) || attempt.current) return;
    const controller = new AbortController();
    attempt.current = controller;
    setState("working");
    const request = pairAndroid(guide, Number(port), field.value, controller.signal);
    field.value = "";
    setValid(false);
    try {
      setState((await request).paired === true ? "paired" : "failed");
    } catch (error) {
      setState(error instanceof ApiError && error.payload.code === "host_key_mismatch" ? "mismatch" : "failed");
    } finally {
      attempt.current = null;
    }
  }
  return <section className="wizard-block android-pair" aria-busy={state === "working"}>
    <p className="block-title">{t("androidPair.title")}</p>
    <code>{guide.address} · {t("reg.port.adb")} {guide.port}</code>
    {state !== "paired" && <>
      <p className="hint">{t("androidPair.hint")}</p>
      <div className="form-grid">
        <label className="field">
          <span>{t("androidPair.port")}</span>
          <input className="input" inputMode="numeric" maxLength={5} autoComplete="off" disabled={disabled}
            value={port} aria-invalid={!!port && !portOK} onChange={event => setPort(event.target.value)} />
        </label>
        <label className="field">
          <span>{t("androidPair.code")}</span>
          <input className="input" ref={pin} type="password" inputMode="numeric" autoComplete="off"
            spellCheck={false} maxLength={6} disabled={disabled}
            onInput={event => setValid(/^[0-9]{6}$/.test(event.currentTarget.value))} />
        </label>
      </div>
      <button type="button" className="btn btn-primary" disabled={disabled || !portOK || !valid}
        onClick={() => void submit()}>{t("androidPair.submit")}</button>
    </>}
    {state === "paired" && <p role="status" className="notice ok">{t("androidPair.done")}</p>}
    {state === "failed" && <p role="alert" className="notice stop">{t("androidPair.failed")}</p>}
    {state === "mismatch" && <p role="alert" className="notice stop">{t("mismatch.body")}</p>}
    {onVerify && <button type="button" className="btn btn-sm" disabled={disabled}
      onClick={() => {
        if (pin.current) pin.current.value = "";
        setValid(false);
        void onVerify();
      }}>{t("ld.verify")}</button>}
  </section>;
}
