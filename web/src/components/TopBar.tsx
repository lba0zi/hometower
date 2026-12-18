import { SUPPORTED_LANGS, useT } from "../i18n";
import type { Lang } from "../i18n";
import BrandMark from "./BrandMark";
import { MoonIcon, RefreshIcon, SunIcon } from "./Icons";

export type Theme = "dark" | "light";

interface TopBarProps {
  mode: "demo" | "local";
  lang: Lang;
  onLang: (lang: Lang) => void;
  theme: Theme;
  onTheme: (theme: Theme) => void;
  syncing: boolean;
  lastSync: string;
  onRefresh: () => void;
}

export default function TopBar({
  mode,
  lang,
  onLang,
  theme,
  onTheme,
  syncing,
  lastSync,
  onRefresh,
}: TopBarProps) {
  const t = useT();
  return (
    <header className="topbar">
      <div className="brand">
        <BrandMark />
        <div>
          <p className="brand-title">{mode === "local" ? t("app.title.local") : t("app.title.demo")}</p>
          <p className="brand-sub">{mode === "local" ? t("app.sub.local") : t("app.sub.demo")}</p>
        </div>
      </div>

      <div className="topbar-tools">
        <span className="sync">
          <span className={syncing ? "pulse warn" : "pulse"} />
          <span>{syncing ? t("topbar.refreshing") : t("topbar.synced")}</span>
          <strong>{lastSync === "" ? t("topbar.never") : lastSync}</strong>
        </span>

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

        <div className="seg" role="group" aria-label={t("topbar.theme")}>
          <button
            type="button"
            className={theme === "dark" ? "seg-btn on" : "seg-btn"}
            aria-pressed={theme === "dark"}
            onClick={() => onTheme("dark")}
          >
            <MoonIcon width={13} height={13} /> {t("topbar.theme.dark")}
          </button>
          <button
            type="button"
            className={theme === "light" ? "seg-btn on" : "seg-btn"}
            aria-pressed={theme === "light"}
            onClick={() => onTheme("light")}
          >
            <SunIcon width={13} height={13} /> {t("topbar.theme.light")}
          </button>
        </div>

        <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={syncing}>
          <RefreshIcon width={14} height={14} /> {t("topbar.refresh")}
        </button>
      </div>
    </header>
  );
}
