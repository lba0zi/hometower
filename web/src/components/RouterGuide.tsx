import { useState } from "react";
import type { Translate } from "../i18n";
import { useT } from "../i18n";
import type { DiscoveryLead, OperationFailure } from "../types";
import { ApiError } from "../api";
import { KeyIcon } from "./Icons";

// Discovery data is an untrusted suggestion. A vendor or model can describe
// many different firmware builds and must never select a privileged account.
export function routerHint(fields: (string | undefined)[]) {
  const text = fields.join(" ");
  if (/(?:^|[^a-z0-9])(?:openwrt|istoreos|immortalwrt)(?![a-z])/i.test(text)) return "openwrt";
  if (/路由|路由器|(?:^|[^a-z0-9])(?:cudy|tr3000|router|gateway|phicomm|n1|luci)(?![a-z0-9])/i.test(text)) return "router";
  return "";
}

export function suggestedSSHPort(lead: DiscoveryLead): string {
  const ssh = /_ssh\._tcp|_sftp-ssh\._tcp/i.test(lead.serviceType) || lead.protocolHint === "ssh";
  return String(ssh && lead.port > 0 && lead.port <= 65535 ? lead.port : 22);
}

// Use the same local vocabulary for the immediate API error and the
// persisted failure. Never echo an SSH prompt or submitted credential.
export function sshActionError(t: Translate, cause: unknown, fallback: string) {
  if (cause instanceof ApiError) {
    const failure = cause.payload.failure as Partial<OperationFailure> | undefined;
    switch (failure?.code ?? cause.payload.code) {
      case "ssh_password_rejected":
        return t("code.ssh_password_rejected") + " · " + t("auth.checkPassword");
      case "ssh_password_unavailable":
        return t("code.ssh_password_unavailable") + " · " + t("auth.manual");
      case "ssh_key_rejected":
        return t("code.ssh_key_rejected");
      case "ssh_unreachable":
        return t("code.ssh_unreachable");
      case "connection_timeout":
        return t("code.connection_timeout");
    }
  }
  return cause instanceof Error && cause.message ? cause.message : fallback;
}

export function failureMessage(t: Translate, failure: OperationFailure) {
  if (failure.code === "ssh_password_rejected" || failure.code === "ssh_password_unavailable") {
    return t("auth.noWrite");
  }
  return failure.message;
}

export function routerNextStep(t: Translate, profile: string | undefined, code: string, fallback: string) {
  if (code === "ssh_password_rejected") return t(profile === "openwrt" ? "auth.checkRouter" : "auth.checkPassword");
  if (code === "ssh_password_unavailable") return t("auth.manual");
  if (profile !== "openwrt") return fallback;
  switch (code) {
    case "ssh_unreachable":
    case "connection_timeout":
      return t("router.setup");
    case "ssh_key_rejected":
    case "account_permission_insufficient":
    case "probe_command_failed":
    case "router_key_unconfirmed":
      return t("router.check");
    default:
      return fallback;
  }
}

interface Props {
  hint: ReturnType<typeof routerHint>;
  active: boolean;
  onChange: (selected: boolean) => void;
  disabled: boolean;
  compact?: boolean;
}

export function RouterGuide({ hint, active, onChange, disabled, compact }: Props) {
  const t = useT();
  const [expanded, setExpanded] = useState(false);
  if (compact && !hint && !active && !expanded) {
    return (
      <button type="button" className="btn btn-ghost btn-sm router-help" onClick={() => setExpanded(true)}>
        {t("router.help")}
      </button>
    );
  }
  return (
    <section className="router-guide" data-selected={active} aria-label={t("router.help")}>
      <div className="router-guide-copy">
        <strong><KeyIcon width={14} height={14} /> {active ? "OpenWrt / iStoreOS · Dropbear" :
          hint === "openwrt" ? t("router.detected") : t("router.help")}</strong>
        <p>{active || hint === "openwrt" ? t("router.setup") : t("router.generic")}</p>
        {active && <p className="router-warning">{t("router.root")}</p>}
      </div>
      <button type="button" className={active ? "btn btn-sm" : "btn btn-sm btn-ghost"}
        disabled={disabled} aria-pressed={active} onClick={() => onChange(!active)}>
        {active ? t("router.reset") : t("router.choose")}
      </button>
    </section>
  );
}
