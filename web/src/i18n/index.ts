import { createContext, useContext } from "react";
import { en } from "./locales/en";
import type { MessageKey } from "./locales/en";

export type Lang = "en" | "zh-CN" | "zh-TW" | "ja" | "ko" | "de" | "fr" | "es" | "pt-BR" | "ru";

export interface SupportedLang {
  code: Lang;
  label: string;
  bcp47: string;
}

export const SUPPORTED_LANGS: ReadonlyArray<SupportedLang> = [
  { code: "en", label: "English", bcp47: "en" },
  { code: "zh-CN", label: "简体中文", bcp47: "zh-CN" },
  { code: "zh-TW", label: "繁體中文", bcp47: "zh-TW" },
  { code: "ja", label: "日本語", bcp47: "ja" },
  { code: "ko", label: "한국어", bcp47: "ko" },
  { code: "de", label: "Deutsch", bcp47: "de" },
  { code: "fr", label: "Français", bcp47: "fr" },
  { code: "es", label: "Español", bcp47: "es" },
  { code: "pt-BR", label: "Português (BR)", bcp47: "pt-BR" },
  { code: "ru", label: "Русский", bcp47: "ru" },
];

type Catalog = Record<MessageKey, string>;

// English is the immediate synchronous fallback; every other locale is a
// same-origin chunk loaded lazily when it is selected.
const CATALOGS: Partial<Record<Lang, Catalog>> = { en };

const CATALOG_LOADERS: Record<Lang, () => Promise<Catalog>> = {
  en: async () => en,
  "zh-CN": async () => (await import("./locales/zh-CN")).zhCN,
  "zh-TW": async () => (await import("./locales/zh-TW")).zhTW,
  ja: async () => (await import("./locales/ja")).ja,
  ko: async () => (await import("./locales/ko")).ko,
  de: async () => (await import("./locales/de")).de,
  fr: async () => (await import("./locales/fr")).fr,
  es: async () => (await import("./locales/es")).es,
  "pt-BR": async () => (await import("./locales/pt-BR")).ptBR,
  ru: async () => (await import("./locales/ru")).ru,
};

const pendingCatalogs = new Map<Lang, Promise<void>>();

/** ensureCatalog loads one locale chunk once; concurrent callers share it. */
export function ensureCatalog(lang: Lang): Promise<void> {
  if (CATALOGS[lang] !== undefined) {
    return Promise.resolve();
  }
  const pending = pendingCatalogs.get(lang);
  if (pending !== undefined) {
    return pending;
  }
  const promise = CATALOG_LOADERS[lang]()
    .then((catalog) => {
      CATALOGS[lang] = catalog;
    })
    .finally(() => {
      pendingCatalogs.delete(lang);
    });
  pendingCatalogs.set(lang, promise);
  return promise;
}

export const LANG_STORAGE_KEY = "hometower.lang";

const LANG_PREFIXES: ReadonlyArray<readonly [string, Lang]> = [
  ["zh-tw", "zh-TW"],
  ["zh-hk", "zh-TW"],
  ["zh-hant", "zh-TW"],
  ["zh-mo", "zh-TW"],
  ["zh", "zh-CN"],
  ["pt", "pt-BR"],
  ["ja", "ja"],
  ["ko", "ko"],
  ["de", "de"],
  ["fr", "fr"],
  ["es", "es"],
  ["ru", "ru"],
  ["en", "en"],
];

/** normalizeLang maps any browser or user supplied tag onto a built-in locale.
 *  Legacy "zh" is treated as Simplified Chinese. */
export function normalizeLang(raw: string | null | undefined): Lang | null {
  if (raw === null || raw === undefined) {
    return null;
  }
  const value = raw.trim().toLowerCase().replace(/_/g, "-");
  if (value === "") {
    return null;
  }
  for (const [prefix, code] of LANG_PREFIXES) {
    if (value === prefix || value.startsWith(`${prefix}-`)) {
      return code;
    }
  }
  return null;
}

/** resolveInitialLang picks the console language in this order:
 *  URL ?lang=, stored preference (migrating legacy "zh"), browser languages,
 *  then English. */
export function resolveInitialLang(): Lang {
  if (typeof window !== "undefined") {
    try {
      const query = new URLSearchParams(window.location.search).get("lang");
      const fromQuery = normalizeLang(query);
      if (fromQuery !== null) {
        return fromQuery;
      }
    } catch {
      /* an unusual URL must never prevent the console from loading */
    }
    try {
      const stored = window.localStorage.getItem(LANG_STORAGE_KEY);
      const fromStored = normalizeLang(stored);
      if (fromStored !== null) {
        return fromStored;
      }
      const legacy = window.localStorage.getItem("hometower.console.lang");
      const fromLegacy = normalizeLang(legacy);
      if (fromLegacy !== null) {
        return fromLegacy;
      }
    } catch {
      /* a private window may refuse storage */
    }
    try {
      const candidates =
        Array.isArray(navigator.languages) && navigator.languages.length > 0
          ? navigator.languages
          : [navigator.language];
      for (const candidate of candidates) {
        const matched = normalizeLang(candidate);
        if (matched !== null) {
          return matched;
        }
      }
    } catch {
      /* navigator may be unavailable in an unusual embedding */
    }
  }
  return "en";
}

/** persistLang stores the preference and keeps the document language in sync. */
export function persistLang(lang: Lang): void {
  try {
    window.localStorage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    /* a private window may refuse storage: the choice then lasts for this page */
  }
  try {
    document.documentElement.lang = lang;
  } catch {
    /* no document in a non-browser test environment */
  }
}

export type { MessageKey };
export type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;

export function translate(lang: Lang, key: MessageKey, vars?: Record<string, string | number>): string {
  const template = CATALOGS[lang]?.[key] ?? en[key];
  if (vars === undefined) {
    return template;
  }
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = vars[name];
    return value === undefined ? match : String(value);
  });
}

export const LangContext = createContext<Lang>("en");

/** useLang returns the active language code. */
export function useLang(): Lang {
  return useContext(LangContext);
}

/** useT returns the translator of the active language. */
export function useT(): Translate {
  const lang = useContext(LangContext);
  return (key, vars) => translate(lang, key, vars);
}

/** osFamilyLabel renders the OS family of a device in the active language.
 *  A value the console does not know is reported as unknown, never echoed. */
export function osFamilyLabel(t: Translate, family: string | undefined): string {
  switch (family) {
    case "linux":
      return t("dev.os.linux");
    case "macos":
      return t("dev.os.macos");
    case "windows":
      return t("dev.os.windows");
    case "android":
      return t("dev.os.android");
    default:
      return t("common.unknown");
  }
}

/** protocolLabel renders the transport of a device in the active language. */
export function protocolLabel(t: Translate, protocol: string | undefined): string {
  switch (protocol) {
    case "ssh":
      return t("dev.protocol.ssh");
    case "adb-tls":
      return t("dev.protocol.adb-tls");
    case "adb-tcp":
      return t("dev.protocol.adb-tcp");
    default:
      return t("common.unknown");
  }
}

/** keyringBackendLabel renders a keyring backend identifier in plain words. */
export function keyringBackendLabel(t: Translate, backend: string | undefined): string {
  switch (backend) {
    case "wincred":
      return t("stat.keyring.backend.wincred");
    case "keychain":
      return t("stat.keyring.backend.keychain");
    case "secret-service":
      return t("stat.keyring.backend.secret-service");
    case "none":
      return t("stat.keyring.backend.none");
    default:
      return backend === undefined || backend === "" ? t("stat.keyring.unknown") : backend;
  }
}

/** deviceSourceLabel renders how a device was added in plain words. */
export function deviceSourceLabel(t: Translate, source: string | undefined): string {
  const value = (source ?? "").trim().toLowerCase();
  switch (value) {
    case "manual":
      return t("dev.source.manual");
    case "discovery":
    case "mdns":
    case "arp":
    case "netbios":
    case "rdns":
      return t("dev.source.discovery");
    default:
      return value === "" ? t("common.unknown") : (source ?? "");
  }
}

/** Locale-aware timestamp helpers, re-exported here so callers can pair them
 *  with useLang() from the same module. */
export { formatClock, formatStamp } from "../format";
