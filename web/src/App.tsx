import { Preferences, type Motion } from "./components/preferences";
import { StationID } from "./components/BrandMark";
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
  const [attempt, setAttempt] = useState(0);
  const [motionMode, setMotion] = useState<Motion>(() => {
    const saved=readStored("hometower.motion");
    return saved==="off" || saved==="calm" ? saved : "on";
  });
  const motion=motionMode!=="off";
  const [hidden, setHidden] = useState(document.hidden);
  const [flip, setFlip] = useState(false);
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
    const visibility = () => {
      setHidden(document.hidden);
      setFlip(false);
    };
    document.addEventListener("visibilitychange", visibility);
    return () => document.removeEventListener("visibilitychange", visibility);
  }, []);

  useEffect(() => {
    let active = true;
    void loadSession()
      .then((session) => {
        if (!active) return;
        if (session.mode === "local" || session.mode === "demo") setMode(session.mode);
        else setError("API");
      })
      .catch((cause) => {
        if (active) setError(cause instanceof Error ? cause.message : "API");
      });
    return () => {
      active = false;
    };
  }, [attempt]);

  const chooseMotion = (next:Motion) => {
    writeStored("hometower.motion",next);
    setFlip(false);
    setMotion(next);
  };
  const onMotion = () => chooseMotion(motion ? "off" : "on");

  const onTheme = (next: Theme) => {
    document.documentElement.toggleAttribute("data-day", next === "light");
    document.querySelector('meta[name="color-scheme"]')?.setAttribute("content", next);
    setFlip(
      motionMode==="on" &&
        !hidden &&
        navigator.hardwareConcurrency > 2 &&
        !window.matchMedia("(prefers-reduced-motion: reduce), (update: slow)").matches,
    );
    setTheme(next);
    writeStored(THEME_KEY, next);
  };

  const entry = (
    <main className="boot">
      <section className="landing">
        <StationID light={theme === "light"} />
        {!error && (
          <div className="fusion" aria-hidden="true">
            <i />
            <i />
            <i />
          </div>
        )}
        <h1 className="sr">HomeTower</h1>
        {error ? (
          <div role="alert">
            <p>{translate(lang, "app.bootError")}</p>
            <p className="hint">{error}</p>
            <button
              className="btn btn-primary"
              onClick={() => {
                setError("");
                setAttempt((current) => current + 1);
              }}
            >
              {translate(lang, "ui.retry")}
            </button>
          </div>
        ) : (
          <p role="status">{translate(lang, "app.boot")}</p>
        )}
      </section>
    </main>
  );
  const props = { lang, onLang: setLang, theme, onTheme, motion, onMotion };
  const Console = mode === "local" ? LocalConsole : DemoConsole;
  return (
    <LangContext.Provider value={lang}>
      <div
        className={`app theme-${theme}`}
        data-motion={motionMode}
        data-still={!motion || hidden || navigator.hardwareConcurrency <= 2}
      >
        {flip && (
          <div
            className="mirror"
            aria-hidden="true"
            key={theme}
            onAnimationEnd={(e) => {
              if (e.animationName === "axis") setFlip(false);
            }}
          >
            <i />
            <i />
          </div>
        )}
        <Preferences.Provider value={{theme,setTheme:onTheme,language:lang,setLanguage:setLang,motion:motionMode,setMotion:chooseMotion}}>
          <Suspense fallback={entry}>{mode ? <Console {...props} /> : entry}</Suspense>
        </Preferences.Provider>
      </div>
    </LangContext.Provider>
  );
}
