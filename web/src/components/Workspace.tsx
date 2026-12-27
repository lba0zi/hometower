import { useLayoutEffect, useRef, useState, type RefObject, type ReactNode } from "react";
import { useT } from "../i18n";
import { InspectAll, type CardInspections } from "./QuickInspection";
import { ClockIcon, KeyIcon, RadarIcon, ServerIcon, ShieldIcon, CheckIcon } from "./Icons";

export type Tab = "devices" | "discovery" | "vault" | "approvals" | "audit" | "safety";
interface Navigation {
  tab: Tab;
  navigate: (tab: Tab) => void;
  local: boolean;
  pending: number;
}
export function Navigation({ tab, navigate, local, pending }: Navigation) {
  const t = useT();
  const [more, setMore] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    if (!more) return;
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.isComposing) {
        setMore(false);
        toggle.current?.focus();
      }
    };
    const outside = (event: Event) => {
      if (event.target instanceof Element && !event.target.closest(".topbar-tools,.tabs")) setMore(false);
    };
    document.addEventListener("keydown", escape);
    document.addEventListener("pointerdown", outside);
    return () => {
      document.removeEventListener("keydown", escape);
      document.removeEventListener("pointerdown", outside);
    };
  }, [more]);
  const links = [
    ["devices", ServerIcon, t("nav.home")],
    ["discovery", RadarIcon, t("ui.discovery")],
    ["vault", KeyIcon, t("nav.clients")],
    ["approvals", CheckIcon, t("appr.title")],
    ["audit", ClockIcon, t("nav.audit")],
    ["safety", ShieldIcon, t("ui.safety")],
  ] as const;
  return (
    <nav className="tabs" data-more={more} data-local={local} aria-label="HomeTower">
      {links.map(([key, Icon, label]) =>
        !local && (key === "discovery" || key === "vault") ? null : (
          <button
            key={key}
            data-tab={key}
            type="button"
            className={tab === key ? "tab on" : "tab"}
            aria-current={tab === key ? "page" : undefined}
            onClick={() => {
              setMore(false);
              navigate(key);
              if (["vault", "audit", "safety"].includes(key)) toggle.current?.focus();
            }}
          >
            <Icon width={17} height={17} />
            {label}
            {key === "approvals" && pending > 0 && <span className="tab-count alert">{pending}</span>}
          </button>
        ),
      )}
      <button
        type="button"
        ref={toggle}
        className={"tab more" + (["vault", "audit", "safety"].includes(tab) ? " active" : "")}
        aria-expanded={more}
        onClick={() => setMore(!more)}
      >
        <span aria-hidden="true">•••</span>
        {t("nav.more")}
      </button>
    </nav>
  );
}

export function Overview({
  navigate,
  local,
  pending,
  total,
  showBeacon,
  cardChecks,
  online,
  children,
}: Omit<Navigation, "tab"> & {
  showBeacon?: () => void;
  cardChecks?: CardInspections;
  total: number;
  online: number;
  children: ReactNode;
}) {
  const t = useT();
  const [mapOpen, setMapOpen] = useState(false);
  return (
    <section className="overview">
      <div className="headline">
        <h2>{t("ui.home")}</h2>
        <button className="btn start" onClick={() => navigate(local ? "discovery" : "approvals")}>
          ＋ {local ? t("reg.title") : t("appr.create.title")}
        </button>
      </div>
      <div className="switchline">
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
        <div className="btn-row">
          {cardChecks && total > 0 && <InspectAll checks={cardChecks} />}
          {showBeacon && total > 0 && (
            <button className="btn beacon-return" type="button" onClick={showBeacon}>
              ← {t("beacon.title")}
            </button>
          )}
          <div className="segments" data-map={mapOpen}>
            <button type="button" aria-pressed={!mapOpen} onClick={() => setMapOpen(false)}>
              {t("dev.title")}
            </button>
            <button
              type="button"
              className="map-switch"
              aria-pressed={mapOpen}
              onClick={() => setMapOpen(true)}
            >
              {t("topo.title")}
            </button>
          </div>
        </div>
      </div>
      {mapOpen && (
        <article className="card chart">
          {children}
          <button type="button" className="btn" onClick={() => navigate("safety")}>
            {t("ui.safety")} ↗
          </button>
        </article>
      )}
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
      if (
        opener instanceof HTMLElement &&
        opener.isConnected &&
        (panel?.contains(document.activeElement) || document.activeElement === document.body)
      ) {
        requestAnimationFrame(() => opener.focus());
      }
    };
  }, [trigger]);
  useLayoutEffect(() => {
    const dismiss = (event: KeyboardEvent) => {
      if (
        event.key !== "Escape" ||
        event.isComposing ||
        event.defaultPrevented ||
        document.querySelector('.tabs[data-more="true"]')
      )
        return;
      if (document.querySelector(".surface") === ref.current) {
        event.preventDefault();
        close();
      }
    };
    document.addEventListener("keydown", dismiss);
    return () => document.removeEventListener("keydown", dismiss);
  }, [close]);
  return (
    <div ref={ref} className="surface" tabIndex={-1}>
      {children}
    </div>
  );
}
