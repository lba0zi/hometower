import { failureMessage, routerNextStep, sshActionError } from "./RouterGuide";
import { CodeLabel, labelFor } from "./CodeLabel";
import { useEffect, useState } from "react";
import type { KeyInstallOptions, VerifyResult, Wizard, WizardStep } from "../types";
import { RootPasswordStatus } from "./RootPasswordStatus";
import { osFamilyLabel, protocolLabel, useT } from "../i18n";
import type { MessageKey } from "../i18n";
import { PlatformPicker, ProfileInstall, type ChangePlatform } from "./SSHSetup";
import { CopyButton } from "./CopyButton";
import { AndroidPairing } from "./AndroidPairing";
import { EndpointIdentity, type IdentityActions } from "./SSHIdentity";
import { KeyIcon } from "./Icons";

const FALLBACK_STEPS = [
  "ssh_reachable",
  "fingerprint_verified",
  "account_key",
  "connection_verified",
  "authorization",
] as const;

function stepLabel(key: string): MessageKey {
  switch (key) {
    case "ssh_reachable":
      return "wiz.step.ssh_reachable";
    case "fingerprint_verified":
      return "wiz.step.fingerprint_verified";
    case "account_key":
      return "wiz.step.account_key";
    case "connection_verified":
      return "wiz.step.connection_verified";
    case "authorization":
      return "wiz.step.authorization";
    default:
      return "common.unknown";
  }
}

function statusClass(status: string): string {
  switch (status) {
    case "done":
      return "step done";
    case "current":
      return "step on";
    case "blocked":
      return "step stop";
    default:
      return "step";
  }
}

function statusLabelKey(status: string): MessageKey {
  switch (status) {
    case "done":
      return "wiz.status.done";
    case "current":
      return "wiz.status.current";
    case "blocked":
      return "wiz.status.blocked";
    default:
      return "wiz.status.pending";
  }
}

// The step cursor describes workflow progress, not permission or connection state.
// Only a server confirmation can mark the last two steps as successful.
function displayStep(wizard: Wizard, step: WizardStep): WizardStep {
  if (step.status === "blocked") return step;
  if (step.key !== "authorization" && step.key !== "connection_verified") return step;
  const confirmed =
    step.key === "authorization" ? wizard.authorizationState === "authorized" : wizard.connectionVerified === true;
  const status = confirmed ? "done" : step.status === "done" ? "pending" : step.status;
  return status === step.status ? step : { key: step.key, status };
}

interface TakeoverWizardProps {
  identity?: IdentityActions;
  onPlatform?: ChangePlatform;
  wizard: Wizard;
  onClose: () => void;
  onVault: () => void;
  busy: boolean;
  feedback?: { online: boolean; message?: string };
  onVerify?: () => Promise<void>;
  onInstallKey?: (deviceId: string, password: string, options?: KeyInstallOptions) => Promise<VerifyResult>;
  onForgetPassword: (id: string) => Promise<void>;
}

/** TakeoverWizard is the panel form of the takeover guide: every command can
 *  be copied with one click and the fingerprint stays visible for comparison.
 *  An optional local-only password installer is available for SSH
 *  devices after their host key fingerprint was confirmed. */
export default function TakeoverWizard({
  wizard,
  identity,
  onClose,
  onVault,
  busy,
  feedback,
  onVerify,
  onPlatform,
  onInstallKey,
  onForgetPassword,
}: TakeoverWizardProps) {
  const t = useT();
  const steps = (wizard.steps?.length ? wizard.steps : FALLBACK_STEPS.map((key) => ({ key, status: "pending" }))).map(
    (step) => displayStep(wizard, step),
  );
  const wireless = wizard.protocol === "adb-tls" && wizard.osFamily === "android";
  const label = (key: string) => wireless && key === "ssh_reachable" ? "dev.protocol.adb-tls" :
    wireless && key === "account_key" ? "androidPair.title" : stepLabel(key);
  const [viewing, select] = useState(
    () => wizard.currentStep || steps.find((step) => step.status === "current")?.key || steps[0]?.key,
  );
  useEffect(() => {
    if (wizard.currentStep) select(wizard.currentStep);
  }, [wizard.currentStep]);
  const selection = Math.max(
    0,
    steps.findIndex((step) => step.key === viewing),
  );
  const [back, setBack] = useState(false);
  const current = steps[selection];
  const info = {
    ssh_reachable: (wireless ? "" : wizard.username + "@") + wizard.address + ":" + wizard.port,
    fingerprint_verified: t(wireless ? "androidPair.pin" : "wiz.probeHint"),
    account_key: wizard.keyComment || t("wiz.setup"),
    connection_verified:
      wizard.connectionVerified === true
        ? t("wiz.verified")
        : wizard.connectionVerified === false
          ? t("wiz.unverified")
          : t("common.unknown"),
    authorization: labelFor(t, "authorization", wizard.authorizationState),
  };
  const openWrt = wizard.sshProfile === "openwrt";
  const [acknowledged, acknowledge] = useState(false);
  const mismatch = steps.some(s => s.key === "fingerprint_verified" && s.status === "blocked");
  const passwordAvailable = !mismatch && wizard.protocol === "ssh" && (wizard.hostKeyFingerprint ?? "") !== "";
  const profileAvailable = passwordAvailable && !openWrt && wizard.resumeAvailable && onInstallKey !== undefined;
  const [mode, setMode] = useState<"manual" | "password" | "profile">("manual");
  const [password, setPassword] = useState<string>("");
  const isRoot = passwordAvailable && wizard.username === "root";
  const [remember, setRemember] = useState(false);
  const [reuse, setReuse] = useState(false);
  const usingSaved = isRoot && wizard.rootPasswordState === "saved" && reuse;
  const [saveIssue, setSaveIssue] = useState(false);
  const [installing, setInstalling] = useState<boolean>(false);
  const [installed, setInstalled] = useState<boolean>(false);
  const [installError, setInstallError] = useState<string>("");

  useEffect(() => {
    setReuse(false);
    setRemember(false);
    setPassword("");
    acknowledge(false);
  }, [wizard.rootPasswordState, wizard.paused, mode, wizard.osFamily]);

  useEffect(() => {
    if ((!passwordAvailable && mode === "password") || (!profileAvailable && mode === "profile")) setMode("manual");
  }, [passwordAvailable, profileAvailable, mode]);

  const localizedHint = openWrt ? t("router.setup") :
    wizard.protocol === "ssh" && wizard.osFamily === "linux" ? t("wiz.linux") :
    wizard.osFamily === "macos"
      ? t("wiz.setupHint.macos")
      : wizard.osFamily === "windows"
        ? t("wiz.setupHint.windows")
        : wizard.osFamily === "android" && wizard.protocol === "adb-tls"
          ? t("wiz.setupHint.android.adb-tls")
          : wizard.osFamily === "android" && wizard.protocol === "adb-tcp"
            ? t("wiz.setupHint.android.adb-tcp")
            : undefined;
  const setupHint =
    localizedHint !== undefined && localizedHint !== ""
      ? localizedHint
      : wizard.setupHint !== undefined && wizard.setupHint !== ""
        ? wizard.setupHint
        : undefined;

  const submitPassword = async () => {
    if (busy || installing || !passwordAvailable || onInstallKey === undefined || (!usingSaved && !password) || (openWrt && !acknowledged) || wizard.paused) {
      return;
    }
    const save = isRoot && !wizard.rootPasswordState && remember;
    const options: KeyInstallOptions | undefined = usingSaved || save
      ? { passwordMode: usingSaved ? "saved" : "remember", expectedFingerprint: wizard.hostKeyFingerprint }
      : undefined;
    setSaveIssue(false);
    setRemember(false);
    setReuse(false);
    // Clear the password from React state immediately after submit.
    setPassword("");
    acknowledge(false);
    setInstalling(true);
    setInstalled(false);
    setInstallError("");
    try {
      const result = await onInstallKey(wizard.deviceId, usingSaved ? "" : password, options);
      setSaveIssue(save && result.online && result.rootPasswordState !== "saved");
      if (result.online === true) setInstalled(true);
      else setInstallError(result.message || t("ld.verify.offline"));
    } catch (cause) {
      setInstallError(sshActionError(t, cause, t("wiz.password.error")));
    } finally {
      setPassword("");
      setInstalling(false);
    }
  };

  return (
    <article className="card">
      <div className="card-head">
        <div>
          <p className="eyebrow">{t("ld.guide")}</p>
          <h3 className="card-title">{t("wiz.title", { alias: wizard.alias })}</h3>
          <p className="card-sub">{t(wireless ? "androidPair.pin" : "wiz.sub")}</p>
        </div>
        <div className="card-tools">
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose}>
            {t("wiz.close")}
          </button>
        </div>
      </div>

      {openWrt && (
        <div className="router-guide" data-selected="true">
          <div className="router-guide-copy">
            <strong className="mono">{info.ssh_reachable}</strong>
            <p className="router-warning">{t("router.root")}</p>
            <p>{t("router.password")}</p>
            <code>/etc/dropbear/authorized_keys</code>
          </div>
        </div>
      )}
      <ol className="steps">
        {steps.map((step, index) => (
          <li key={step.key}>
            <button
              type="button"
              className={statusClass(step.status)}
              aria-pressed={selection === index}
              aria-current={step.status !== "done" && wizard.currentStep === step.key ? "step" : undefined}
              onClick={() => {
                setBack(index < selection);
                select(step.key);
              }}
            >
              <span className="step-num">{index + 1}</span> {t(label(step.key))}
              <span className="step-status">
                {step.status === "done" && step.key === "authorization"
                  ? t("wiz.authorizedState")
                  : t(statusLabelKey(step.status))}
              </span>
            </button>
          </li>
        ))}
      </ol>
      <section className={back ? "fold back" : "fold"} key={selection} aria-live="polite">
        <span className="chip brand">
          {t("wiz.viewing")} · {selection + 1}
        </span>
        <strong>{t(label(current?.key ?? ""))}</strong>
        <span>
          {current && Object.hasOwn(info, current.key) ? info[current.key as keyof typeof info] : current?.key}
        </span>
        {current?.key === "connection_verified" && onVerify && wizard.hostKeyFingerprint && !mismatch && (
          <button type="button" className="btn btn-sm" disabled={busy || installing || wizard.paused} onClick={() => void onVerify()}>
            {wizard.connectionVerified ? t("detail.retest") : t("ld.verify")}
          </button>
        )}
        {current?.key === "connection_verified" && feedback && (
          <span role="status">
            {t("wiz.testResult")} · {feedback.online ? t("ld.verify.online") : t("ld.verify.offline")}{" "}
            {feedback.message}
          </span>
        )}
        {current?.key === "authorization" && (
          <button className="btn btn-sm" disabled={busy || wizard.paused || !wizard.connectionVerified || mismatch} onClick={onVault}>
            {t("vault.title")} →
          </button>
        )}
        {current?.detail && wizard.protocol !== "ssh" && (
          <details className="step-info">
            <summary>{t("wiz.details")}</summary>
            <p>{current.detail}</p>
          </details>
        )}
      </section>

      {identity && (wireless || wizard.protocol === "ssh") && !wizard.hostKeyFingerprint && (
        <EndpointIdentity guide={wizard} actions={identity} busy={busy} />
      )}
      {mismatch && <p className="notice stop" role="alert">{t("mismatch.body")}</p>}
      {wizard.paused && <p className="notice warn">{t("detail.pausedHint")}</p>}
      {wizard.connectionVerified && wizard.authorizationState !== "authorized" && <p className="hint">{t("wiz.optional")}</p>}
      {wizard.resumeAvailable === true && <p className="hint">{t("wiz.resume")}</p>}

      {wizard.failure !== undefined && (
        <div className="notice stop" role="alert">
          <span className="notice-dot" />
          <div className="notice-body">
            <span className="notice-title">
              {t("wiz.failure")} · <CodeLabel raw={wizard.failure.code} kind="result" />
            </span>
            <span>{failureMessage(t, wizard.failure)}</span>
            <span className="hint">
              {t("detail.nextStep")}: {routerNextStep(t, wizard.sshProfile, wizard.failure.code, wizard.failure.nextStep)}
            </span>
          </div>
        </div>
      )}

      <dl className="kv">
        <dt>{t("detail.entryModes")}</dt>
        <dd>
          {(wizard.entryModes ?? []).map((mode) => (
            <span className="chip" key={mode}>
              {mode === "manual" ? t("detail.entry.manual") : t("detail.entry.agent")}
            </span>
          ))}
        </dd>
        {current?.key !== "authorization" && (
          <>
            <dt>{t("detail.authorization")}</dt>
            <dd>{info.authorization}</dd>
          </>
        )}
      </dl>

      <div className="wizard">
        <div className="wizard-block">
          <p className="block-title">{t("wiz.platform")}</p>
          <p className="hint">
            {openWrt ? "OpenWrt / iStoreOS · Dropbear" : osFamilyLabel(t, wizard.osFamily)} · {protocolLabel(t, wizard.protocol)}
          </p>
          <PlatformPicker key={wizard.osFamily} guide={wizard} busy={busy} onChange={onPlatform} />
          {wizard.protocol === "adb-tcp" && <p className="chip plaintext">{t("dev.adb.plaintext")}</p>}
          {setupHint !== undefined && (
            <div className="notice warn">
              <span className="notice-dot" />
              <div className="notice-body">
                <span className="notice-title">{t("wiz.setup")}</span>
                <span>{setupHint}</span>
              </div>
            </div>
          )}
        </div>

        {wizard.hostKeyFingerprint && <div className="wizard-block">
          <p className="block-title">
            <KeyIcon width={13} height={13} /> {t("wiz.hostKey")}
          </p>
          <div className="fingerprint">
            <span className="fingerprint-value">
              {wizard.hostKeyAlgorithm} {wizard.hostKeyFingerprint}
            </span>
            <span className="hint mono">{wizard.keyComment}</span>
          </div>
        </div>}

        {wireless && !mismatch && wizard.hostKeyFingerprint && wizard.resumeAvailable && !wizard.connectionVerified && !wizard.paused && (
          <AndroidPairing guide={wizard} busy={busy} onVerify={onVerify ? async () => {
            setBack(false);
            select("connection_verified");
            await onVerify();
          } : undefined} />
        )}

        {passwordAvailable && (
          <div className="wizard-block">
            <div className="btn-row" role="group" aria-label={t("wiz.install")}>
              <button
                type="button"
                className={mode === "manual" ? "btn btn-sm btn-primary" : "btn btn-sm"}
                aria-pressed={mode === "manual"}
                onClick={() => {
                  setPassword("");
                  acknowledge(false);
                  setMode("manual");
                }}
              >
                {t("wiz.tab.manual")}
              </button>
              <button
                type="button"
                className={mode === "password" ? "btn btn-sm btn-primary" : "btn btn-sm"}
                aria-pressed={mode === "password"}
                onClick={() => setMode("password")}
              >
                {t(isRoot ? "router.usePassword" : "wiz.tab.password")}
              </button>
              {profileAvailable && (
                <button type="button" className={mode === "profile" ? "btn btn-sm btn-primary" : "btn btn-sm"}
                  aria-pressed={mode === "profile"} disabled={busy || wizard.paused} onClick={() => setMode("profile")}>
                  {t("ssh.profile")} / {t("m1.identity")}
                </button>
              )}
            </div>
          </div>
        )}

        {mode === "profile" && profileAvailable && onInstallKey && (
          <ProfileInstall guide={wizard} busy={busy} install={onInstallKey} />
        )}

        {!wireless && !mismatch && (wizard.protocol !== "ssh" || wizard.hostKeyFingerprint) && mode === "manual" && wizard.authorizedKeyLine && (
          <>
            <div className="wizard-block fold back">
              <p className="block-title">{t("wiz.authorized")}</p>
              <div className="copy-row">
                <pre className="code">{wizard.authorizedKeyLine}</pre>
                <CopyButton value={wizard.authorizedKeyLine} />
              </div>
            </div>

            <div className="wizard-block">
              <p className="block-title">{t(openWrt ? "wiz.setup" : "wiz.install")}</p>
              {openWrt ? <p>{t("router.manual")}</p> : (
                <div className="copy-row">
                  <pre className="code">{wizard.installCommand}</pre>
                  <CopyButton value={wizard.installCommand} />
                </div>
              )}
            </div>
          </>
        )}

        {mode === "manual" && passwordAvailable && wizard.resumeAvailable && wizard.authorizedKeyLine && onVerify && current?.key !== "connection_verified" && (
          <button type="button" className="btn btn-primary" disabled={busy || installing || wizard.paused}
            onClick={() => { setBack(false); select("connection_verified"); void onVerify(); }}>{t("ld.verify")}</button>
        )}

        {mode === "password" && passwordAvailable && (
          <div className="wizard-block fold">
            <p className="block-title">{t(isRoot ? "router.usePassword" : "wiz.password.title")}</p>
            <div className="notice warn">
              <span className="notice-dot" />
              <div className="notice-body">
                <span>{t(isRoot ? "root.privacy" : "wiz.password.body")}</span>
                <span className="hint">{t("wiz.password.caution")}</span>
              </div>
            </div>
            {openWrt && (
              <label className="check router-ack">
                <input type="checkbox" checked={acknowledged} disabled={busy || installing}
                  onChange={(event) => acknowledge(event.target.checked)} />
                <span>{t("router.confirm")}</span>
              </label>
            )}
            <RootPasswordStatus wizard={wizard} busy={busy || installing} onForget={onForgetPassword} />
            {isRoot && wizard.rootPasswordState === "saved" && (
              <label className="check router-ack">
                <input type="checkbox" checked={usingSaved} disabled={busy || installing || wizard.paused}
                  onChange={(event) => { setReuse(event.target.checked); setPassword(""); }} />
                <span>{t("root.reuse")}</span>
              </label>
            )}
            <div className="form-grid">
              {!usingSaved && <label className="field">
                <span>{isRoot ? "root · " : ""}{t("wiz.password.input")}</span>
                <input
                  className="input"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  value={password}
                  placeholder={t(isRoot ? "wiz.password.input" : "wiz.password.placeholder")}
                  disabled={busy || wizard.paused || installing || !passwordAvailable || onInstallKey === undefined}
                  onChange={(event) => setPassword(event.target.value)}
                />
                <span className="hint">{t("wiz.password.clearHint")}</span>
              </label>}
              {isRoot && !wizard.rootPasswordState && (
                <label className="check root-choice" data-selected={remember}>
                  <input type="checkbox" checked={remember} disabled={busy || installing || wizard.paused}
                    onChange={(event) => setRemember(event.target.checked)} />
                  <span>{t("root.remember")}<small className="hint">{t("root.hint")}</small></span>
                </label>
              )}
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busy || installing || wizard.paused || (!usingSaved && !password) || !passwordAvailable || onInstallKey === undefined || (openWrt && !acknowledged)}
                onClick={() => void submitPassword()}
              >
                {installing ? t("wiz.password.busy") : t("wiz.password.submit")}
              </button>
            </div>
            {saveIssue && <div className="notice warn" role="alert">{t("root.saveFailed")}</div>}
            {installed && (
              <div className="notice ok">
                <span className="notice-dot" />
                <div className="notice-body">
                  <span>{t("wiz.password.success")}</span>
                </div>
              </div>
            )}
            {installError !== "" && (
              <div className="notice stop" role="alert">
                <span className="notice-dot" />
                <div className="notice-body">
                  <span>{installError}</span>
                  {openWrt && <span>{t("router.check")}</span>}
                </div>
              </div>
            )}
          </div>
        )}

        <div className="wizard-block">
          <p className="block-title">{t("wiz.steps")}</p>
          <ul className="check-list">
            {(wireless ? [t("androidPair.pin"), t("androidPair.hint"), t("ld.verify"), t("wiz.optional")] : openWrt ? [t("wiz.probeHint"), t("router.manual"), t("router.check")] : wizard.protocol === "ssh" ? [t("wiz.probeHint"), t("wiz.install"), t("ld.verify"), t("wiz.optional")] : wizard.verifySteps ?? []).map((step) => (
              <li className="check-item" key={step}>
                <span className="fact-mark">→</span>
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </div>

        {(wizard.removalCommand || wizard.keyComment) && <div className="wizard-block">
          <p className="block-title">{t("wiz.removal")}</p>
          {openWrt ? <p>{t("router.remove")}</p> : wizard.removalCommand && (
            <div className="copy-row">
              <pre className="code">{wizard.removalCommand}</pre>
              <CopyButton value={wizard.removalCommand} />
            </div>
          )}
          {wizard.keyComment && <p className="hint">
            {t("wiz.marker")}: {openWrt ? wizard.keyComment : wizard.removalMarkerHint}
          </p>}
        </div>}
      </div>
    </article>
  );
}
