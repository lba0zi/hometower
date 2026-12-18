import type { Wizard } from "../types";
import { osFamilyLabel, protocolLabel, useT } from "../i18n";
import { CopyButton } from "./CopyButton";
import { KeyIcon } from "./Icons";

interface TakeoverWizardProps {
  wizard: Wizard;
  onClose: () => void;
}

/** TakeoverWizard is the panel form of the takeover guide: every command can
 *  be copied with one click and the fingerprint stays visible for comparison. */
export default function TakeoverWizard({ wizard, onClose }: TakeoverWizardProps) {
  const t = useT();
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
          {wizard.setupHint !== undefined && wizard.setupHint !== "" && (
            <div className="notice warn">
              <span className="notice-dot" />
              <div className="notice-body">
                <span className="notice-title">{t("wiz.setup")}</span>
                <span>{wizard.setupHint}</span>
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
