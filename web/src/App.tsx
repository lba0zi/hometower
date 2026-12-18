import { Suspense, lazy, useEffect, useState } from "react";
import { loadSession } from "./api";
import type { Theme } from "./components/TopBar";
import { LangContext, ensureCatalog, persistLang, resolveInitialLang, translate } from "./i18n";
import type { Lang } from "./i18n";

const LocalConsole = lazy(() => import("./LocalConsole"));
const DemoConsole = lazy(() => import("./DemoConsole"));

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
  const [lang, setLang] = useState<Lang>(() => resolveInitialLang());
  const [theme, setTheme] = useState<Theme>(() => (readStored(THEME_KEY) === "light" ? "light" : "dark"));
  const [, setCatalogVersion] = useState(0);

  useEffect(() => {
    persistLang(lang);
    let cancelled = false;
    void ensureCatalog(lang)
      .then(() => {
        if (!cancelled) {
          setCatalogVersion((version) => version + 1);
        }
      })
      .catch(() => {
        /* keep the synchronous English fallback if a locale chunk cannot load */
      });
    return () => {
      cancelled = true;
    };
  }, [lang]);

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
  };

  const onTheme = (next: Theme) => {
    setTheme(next);
    writeStored(THEME_KEY, next);
  };

  return (
    <LangContext.Provider value={lang}>
      <div className={theme === "light" ? "app theme-light" : "app theme-dark"}>
        {mode === "local" ? (
          <Suspense
            fallback={
              <div className="boot">
                <p>{translate(lang, "app.boot")}</p>
              </div>
            }
          >
            <LocalConsole lang={lang} onLang={onLang} theme={theme} onTheme={onTheme} />
          </Suspense>
        ) : mode === "" ? (
          <div className="boot">
            <p>{error !== "" ? error : translate(lang, "app.boot")}</p>
          </div>
        ) : (
          <Suspense
            fallback={
              <div className="boot">
                <p>{translate(lang, "app.boot")}</p>
              </div>
            }
          >
            <DemoConsole lang={lang} onLang={onLang} theme={theme} onTheme={onTheme} />
          </Suspense>
        )}
      </div>
    </LangContext.Provider>
  );
}
