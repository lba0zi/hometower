import { useEffect, useState } from "react";
import { loadSession } from "./api";
import DemoConsole from "./DemoConsole";
import LocalConsole from "./LocalConsole";
import type { Theme } from "./components/TopBar";
import { LangContext, translate } from "./i18n";
import type { Lang } from "./i18n";

const LANG_KEY = "hometower.console.lang";
const THEME_KEY = "hometower.console.theme";

function readStored(key: string): string {
  try {
    return window.localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

function writeStored(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    /* a private window may refuse storage: the choice then lasts for this page */
  }
}

export default function App() {
  const [mode, setMode] = useState<string>("");
  const [error, setError] = useState<string>("");
  const [lang, setLang] = useState<Lang>(() => (readStored(LANG_KEY) === "en" ? "en" : "zh"));
  const [theme, setTheme] = useState<Theme>(() => (readStored(THEME_KEY) === "light" ? "light" : "dark"));

  useEffect(() => {
    void (async () => {
      try {
        const session = await loadSession();
        setMode(session.mode);
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : "the console API is unreachable");
      }
    })();
  }, []);

  const onLang = (next: Lang) => {
    setLang(next);
    writeStored(LANG_KEY, next);
  };

  const onTheme = (next: Theme) => {
    setTheme(next);
    writeStored(THEME_KEY, next);
  };

  return (
    <LangContext.Provider value={lang}>
      <div className={theme === "light" ? "app theme-light" : "app theme-dark"}>
        {mode === "local" ? (
          <LocalConsole lang={lang} onLang={onLang} theme={theme} onTheme={onTheme} />
        ) : mode === "" ? (
          <div className="boot">
            <p>{error !== "" ? error : translate(lang, "app.boot")}</p>
          </div>
        ) : (
          <DemoConsole lang={lang} onLang={onLang} theme={theme} onTheme={onTheme} />
        )}
      </div>
    </LangContext.Provider>
  );
}
