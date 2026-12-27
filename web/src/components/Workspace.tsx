import { useLayoutEffect, useRef, useState, type RefObject, type ReactNode } from "react";
import { useT } from "../i18n";
import { ClockIcon, KeyIcon, RadarIcon, ServerIcon, ShieldIcon, CheckIcon } from "./Icons";
import Beacon from "./Beacon";

export type Tab = "devices" | "discovery" | "vault" | "approvals" | "audit" | "safety";
interface Navigation {
  tab: Tab;
  navigate: (tab: Tab) => void;
  local: boolean;
  pending: number;
}
export function Navigation({ tab, navigate, local, pending }: Navigation) {
  const t = useT();
  const links = [
    ["devices", ServerIcon, t("ui.home")],
    ["discovery", RadarIcon, t("ui.discovery")],
    ["vault", KeyIcon, t("vault.title")],
    ["approvals", CheckIcon, t("appr.title")],
    ["audit", ClockIcon, t("audit.title")],
    ["safety", ShieldIcon, t("ui.safety")],
  ] as const;
  return (
    <nav className="tabs" aria-label="HomeTower">
      {links.map(([key, Icon, label]) =>
        !local && (key === "discovery" || key === "vault") ? null : (
          <button
            key={key}
            type="button"
            className={tab === key ? "tab on" : "tab"}
            aria-current={tab === key ? "page" : undefined}
            onClick={() => navigate(key)}
          >
            <Icon width={17} height={17} />
            {label}
            {key === "approvals" && pending > 0 && <span className="tab-count alert">{pending}</span>}
          </button>
        ),
      )}
    </nav>
  );
}

export function Overview({
  navigate,
  local,
  pending,
  total,
  online,
  children,
}: Omit<Navigation, "tab"> & {
  total: number;
  online: number;
  children: ReactNode;
}) {
  const t = useT();
  const [mapOpen, setMapOpen] = useState(false);
  return (
    <section className="overview">
      <article className="cover">
        <Beacon />
        <div className="summary">
          <div className="metrics">
            <div>
              <span>{t("stat.policy.devices")}</span>
              <strong>{total}</strong>
            </div>
            <div>
              <span>{t("dev.online")}</span>
              <strong>{online}</strong>
            </div>
            <button type="button" onClick={() => navigate("approvals")}>
              <span>{t("tab.pending")} ↗</span>
              <strong>{pending}</strong>
            </button>
          </div>
          <button className="btn start" onClick={() => navigate(local ? "discovery" : "approvals")}>
            {local ? "+ " + t("reg.title") : t("appr.create.title")} →
          </button>
        </div>
      </article>
      <article className="card chart" data-open={mapOpen}>
        <div className="section-head">
          <h2 className="card-title">{t("topo.title")}</h2>
          <button className="btn btn-sm map-switch" aria-expanded={mapOpen} onClick={() => setMapOpen(!mapOpen)}>
            {t("topo.title")} {mapOpen ? "−" : "+"}
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate("safety")}>
            {t("ui.safety")} ↗
          </button>
        </div>
        {children}
      </article>
    </section>
  );
}

// Move focus only on explicit surface changes, never for refreshed data.
export function Surface({
  children,
  close,
  trigger,
}: {
  children: ReactNode;
  close: () => void;
  trigger: RefObject<HTMLElement | null>;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const opener = trigger.current ?? document.activeElement;
    const panel = ref.current;
    if (panel?.parentElement?.querySelector(".surface") !== panel) return;
    panel?.focus({ preventScroll: true });
    panel?.scrollIntoView({ block: "start" });
    return () => {
      if (opener instanceof HTMLElement && opener.isConnected && panel?.contains(document.activeElement)) {
        opener.focus();
      }
    };
  }, [trigger]);
  return (
    <div
      ref={ref}
      className="surface"
      tabIndex={-1}
      onKeyDown={(e) => {
        if (e.key === "Escape" && !e.nativeEvent.isComposing) close();
      }}
    >
      {children}
    </div>
  );
}
