import { createContext } from "react";
import type { Lang } from "../i18n";
import type { Theme } from "./TopBar";

export type Motion = "off" | "calm" | "on";
export const Preferences = createContext<{
  theme: Theme;
  setTheme: (theme: Theme) => void;
  language: Lang;
  setLanguage: (lang: Lang) => void;
  motion: Motion;
  setMotion: (mode: Motion) => void;
} | null>(null);
