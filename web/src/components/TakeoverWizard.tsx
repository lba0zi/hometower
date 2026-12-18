import { useEffect, useState } from "react";
import type { VerifyResult, Wizard } from "../types";
import { osFamilyLabel, protocolLabel, useT } from "../i18n";
import { CopyButton } from "./CopyButton";
import { KeyIcon } from "./Icons";

interface TakeoverWizardProps {
  wizard: Wizard;
  onClose: () => void;
  onInstallKey?: (deviceId: string, password: string) => Promise<VerifyResult>;
}

/** TakeoverWizard is the panel form of the takeover guide: every command can
 *  be copied with one click and the fingerprint stays visible for comparison.
 *  An optional local-only one-time password installer is available for SSH
 *  devices after their host key fingerprint was confirmed. */
export default function TakeoverWizard({ wizard, onClose, onInstallKey }: TakeoverWizardProps) {
  const t = useT();
  const passwordAvailable = wizard.protocol === "ssh" && (wizard.hostKeyFingerprint ?? "") !== "";
  const [mode, setMode] = useState<"manual" | "password">("manual");
  const [password, setPassword] = useState<string>("");
  const [installing, setInstalling] = useState<boolean>(false);
  const [installed, setInstalled] = useState<boolean>(false);
  const [installError, setInstallError] = useState<string>("");

  useEffect(() => {
    if (!passwordAvailable && mode === "password") {
      setMode("manual");
    }
  }, [passwordAvailable, mode]);

  const localizedHint =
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
    if (onInstallKey === undefined || password === "") {
      return;
    }
    const oneTimePassword = password;
    // Clear the password from React state immediately after submit.
    setPassword("");
    setInstalling(true);
    setInstalled(false);
    setInstallError("");
    try {
      await onInstallKey(wizard.deviceId, oneTimePassword);
      setInstalled(true);
    } catch (cause) {
      setInstallError(cause instanceof Error && cause.message !== "" ? cause.message : t("wiz.password.error"));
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
          <p className="card-sub">{t("wiz.sub")}</p>
        </div>
        <div className="card-tools">
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose}>
            {t("wiz.close")}
          </button>
        </div>
      </div>

      <ol className="steps">
        <li className="step done">
          <span className="step-num">1</span> {t("ld.stage.register")}
        </li>
        <li className="step done">
          <span className="step-num">2</span> {t("ld.stage.probe")}
        </li>
        <li className="step done">
          <span className="step-num">3</span> {t("ld.stage.confirm")}
        </li>
        <li className="step on">
          <span className="step-num">4</span> {t("ld.stage.install")}
        </li>
        <li className="step">
          <span className="step-num">5</span> {t("ld.stage.verify")}
        </li>
      </ol>

      <div className="wizard">
        <div className="wizard-block">
          <p className="block-title">{t("wiz.platform")}</p>
          <p className="hint">
            {osFamilyLabel(t, wizard.osFamily)} · {protocolLabel(t, wizard.protocol)}
          </p>
          {wizard.protocol === "adb-tcp" && (
            <p className="chip plaintext">{t("dev.adb.plaintext")}</p>
          )}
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

        <div className="wizard-block">
          <p className="block-title">
            <KeyIcon width={13} height={13} /> {t("wiz.hostKey")}
          </p>
          <div className="fingerprint">
            <span className="fingerprint-value">
              {wizard.hostKeyAlgorithm} {wizard.hostKeyFingerprint}
            </span>
            <span className="hint mono">{wizard.keyComment}</span>
          </div>
        </div>

        {passwordAvailable && (
          <div className="wizard-block">
            <div className="btn-row" role="group" aria-label={t("wiz.install")}>
              <button
                type="button"
                className={mode === "manual" ? "btn btn-sm btn-primary" : "btn btn-sm"}
                aria-pressed={mode === "manual"}
                onClick={() => setMode("manual")}
              >
                {t("wiz.tab.manual")}
              </button>
              <button
                type="button"
                className={mode === "password" ? "btn btn-sm btn-primary" : "btn btn-sm"}
                aria-pressed={mode === "password"}
                onClick={() => setMode("password")}
              >
                {t("wiz.tab.password")}
              </button>
            </div>
          </div>
        )}

        {mode === "manual" && (
          <>
            <div className="wizard-block">
              <p className="block-title">{t("wiz.authorized")}</p>
              <div className="copy-row">
                <pre className="code">{wizard.authorizedKeyLine}</pre>
                <CopyButton value={wizard.authorizedKeyLine} />
              </div>
            </div>

            <div className="wizard-block">
              <p className="block-title">{t("wiz.install")}</p>
              <div className="copy-row">
                <pre className="code">{wizard.installCommand}</pre>
                <CopyButton value={wizard.installCommand} />
              </div>
            </div>
          </>
        )}

        {mode === "password" && passwordAvailable && (
          <div className="wizard-block">
            <p className="block-title">{t("wiz.password.title")}</p>
            <div className="notice warn">
              <span className="notice-dot" />
              <div className="notice-body">
                <span>{t("wiz.password.body")}</span>
                <span className="hint">{t("wiz.password.caution")}</span>
              </div>
            </div>
            <div className="form-grid">
              <label className="field">
                <span>{t("wiz.password.input")}</span>
                <input
                  className="input"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  value={password}
                  placeholder={t("wiz.password.placeholder")}
                  disabled={installing || !passwordAvailable || onInstallKey === undefined}
                  onChange={(event) => setPassword(event.target.value)}
                />
                <span className="hint">{t("wiz.password.clearHint")}</span>
              </label>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={installing || password === "" || !passwordAvailable || onInstallKey === undefined}
                onClick={() => void submitPassword()}
              >
                {installing ? t("wiz.password.busy") : t("wiz.password.submit")}
              </button>
            </div>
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
                </div>
              </div>
            )}
          </div>
        )}

        <div className="wizard-block">
          <p className="block-title">{t("wiz.steps")}</p>
          <ul className="check-list">
            {(wizard.verifySteps ?? []).map((step) => (
              <li className="check-item" key={step}>
                <span className="fact-mark">→</span>
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="wizard-block">
          <p className="block-title">{t("wiz.removal")}</p>
          <div className="copy-row">
            <pre className="code">{wizard.removalCommand}</pre>
            <CopyButton value={wizard.removalCommand} />
          </div>
          <p className="hint">
            {t("wiz.marker")}: {wizard.removalMarkerHint}
          </p>
        </div>
      </div>
    </article>
  );
}
