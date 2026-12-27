import { useState } from "react";
import { useT } from "../i18n";
import type { Wizard } from "../types";

interface Props {
  wizard: Wizard;
  busy: boolean;
  onForget: (deviceId: string) => Promise<void>;
}

// Only the marker crosses the API. Never prefill a password field.
export function RootPasswordStatus({ wizard, busy, onForget }: Props) {
  const t = useT();
  const [confirm, setConfirm] = useState(false);
  const [failed, setFailed] = useState(false);
  if (!wizard.rootPasswordState) return null;
  const forget = async () => {
    if (!confirm) {
      setConfirm(true);
      return;
    }
    setFailed(false);
    try {
      await onForget(wizard.deviceId);
      setConfirm(false);
    } catch {
      setFailed(true);
    }
  };
  const cleanup = failed || wizard.rootPasswordState === "cleanup";
  return (
    <div className="router-guide root-status" data-selected={!cleanup}>
      <div className="router-guide-copy" role="status">
        <span className={cleanup ? "router-warning" : undefined}>{t(cleanup ? "root.cleanup" : "root.saved")}</span>
        {confirm && <p>{t("root.confirm")}</p>}
      </div>
      <div className="btn-row">
        {confirm && <button type="button" className="btn btn-sm" disabled={busy}
          onClick={() => setConfirm(false)}>{t("common.cancel")}</button>}
        <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void forget()}>
          {t(confirm ? "detail.remove.confirm" : "root.forget")}
        </button>
      </div>
    </div>
  );
}
