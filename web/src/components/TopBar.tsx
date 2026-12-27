import { useEffect, useRef, useState } from "react";
import { SUPPORTED_LANGS, useT } from "../i18n";
import type { Lang } from "../i18n";
import BrandMark, { Wordmark } from "./BrandMark";
import { MoonIcon, RefreshIcon, SparkIcon, ShieldIcon, StopIcon, SunIcon } from "./Icons";

export type Theme = "dark" | "light";

interface TopBarProps {
  mode: "demo" | "local";
  lang: Lang;
  onLang: (lang: Lang) => void;
  theme: Theme;
  onTheme: (theme: Theme) => void;
  motion: boolean;
  onMotion: () => void;
  lastSync: string;
  onRefresh: () => Promise<boolean>;
  error: string;
  scanning?: boolean;
  scanDone?: number;
  stop: boolean;
  stopping: boolean;
  onStop: () => Promise<void>;
  safety: () => void;
}

export default function TopBar({
  mode,
  lang,
  onLang,
  theme,
  onTheme,
  motion,
  onMotion,
  lastSync,
  onRefresh,
  error,
  scanning,
  scanDone,
  stop,
  stopping,
  onStop,
  safety,
}: TopBarProps) {
  const t = useT();
  const [manual, setManual] = useState(false);

  const [recentUpdate, setUpdated] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => {
    if (scanDone) {
      window.clearTimeout(timer.current);
      setUpdated(true);
      timer.current = window.setTimeout(() => setUpdated(false), 1300);
    }
    return () => window.clearTimeout(timer.current);
  }, [scanDone]);
  const refresh = async () => {
    setManual(true);
    setUpdated(false);
    window.clearTimeout(timer.current);
    try {
      if (await onRefresh()) {
        setUpdated(true);
        timer.current = window.setTimeout(() => setUpdated(false), 1300);
      }
    } finally {
      setManual(false);
    }
  };
  // A scan may finish while emergency cancellation is in flight.
  // Never overlap that warning with success particles.
  const updated = recentUpdate && !stopping && !stop && !error;
  const active = scanning || manual || (!lastSync && !error);
  const label = scanning
    ? t("ui.scan")
    : manual
      ? t("topbar.refreshing")
      : error
        ? t("ui.retry")
        : !lastSync
          ? t("app.boot")
          : updated
            ? t("ui.ready")
            : lastSync;
  const themeLabel = theme === "dark" ? t("topbar.theme.light") : t("topbar.theme.dark");
  return (
    <header className="topbar">
      <div className="brand" title={t(`app.sub.${mode}`)}>
        <BrandMark />
        <h1 className="brand-title">
          <Wordmark />
          <span className="sr">HomeTower</span>
        </h1>
        <span className={mode === "demo" ? "chip warn" : "chip brand"}>{t(`stat.mode.${mode}`)}</span>
      </div>
      <div className="island-slot">
        <button
          type="button"
          className={`island ${active ? "lit" : error ? "fault" : updated ? "success" : ""}`}
          title={error || t("topbar.refresh")}
          disabled={manual || scanning}
          aria-label={error ? t("ui.retry") : t("topbar.refresh")}
          onClick={() => void refresh()}
        >
          <span className="pulse" />
          {label}
          <RefreshIcon width={14} height={14} />
          {updated && !active && !error && (
            <span className="particles" aria-hidden="true">
              <i />
              <i />
              <i />
              <i />
              <i />
              <i />
            </span>
          )}
        </button>
        <span className="sr" role="status">
          {active || updated || error ? label : ""}
        </span>
      </div>
      <div className="topbar-tools">
        <select
          className="lang-select"
          aria-label={t("topbar.lang")}
          value={lang}
          onChange={(event) => onLang(event.target.value as Lang)}
        >
          {SUPPORTED_LANGS.map((entry) => (
            <option key={entry.code} value={entry.code}>
              {entry.label}
            </option>
          ))}
        </select>
        <button
          type="button"
          className="tool"
          aria-label={t("ui.motion")}
          title={t("ui.motion")}
          aria-pressed={motion}
          onClick={onMotion}
        >
          <SparkIcon width={18} height={18} />
        </button>
        <button
          type="button"
          className="tool"
          aria-label={themeLabel}
          title={themeLabel}
          onClick={() => onTheme(theme === "light" ? "dark" : "light")}
        >
          {theme === "light" ? <MoonIcon width={18} height={18} /> : <SunIcon width={18} height={18} />}
        </button>
      </div>
      <button
        type="button"
        className={stop ? "btn panic stopped" : "btn btn-danger panic"}
        title={stop ? t("ui.safety") : t("stop.desc.released")}
        disabled={stopping}
        onClick={() => {
          if (stop) return safety();
          void onStop();
        }}
      >
        {stop ? (
          <>
            <ShieldIcon width={16} height={16} />
            {t("topo.stop.engaged")}
            <span aria-hidden="true">↗</span>
            <span className="sr">{t("ui.safety")}</span>
          </>
        ) : (
          <>
            <StopIcon width={16} height={16} />
            {t("nav.stop")}
          </>
        )}
      </button>
    </header>
  );
}
