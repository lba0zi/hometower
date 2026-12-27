import { useCallback, useState } from "react";
import { useT } from "../i18n";
import { CheckIcon, CopyIcon } from "./Icons";

interface CopyButtonProps {
  value: string;
  label?: string;
}

export async function copyText(value: string): Promise<boolean> {
  if (!value) return false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // Keep the JSON selectable when the browser denies clipboard access.
    return false;
  }
  const buffer = document.createElement("textarea");
  const previous = document.activeElement;
  buffer.className = "copy-buffer";
  buffer.value = value;
  buffer.readOnly = true;
  try {
    document.body.appendChild(buffer);
    buffer.select();
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    buffer.remove();
    if (previous instanceof window.HTMLElement) previous.focus({ preventScroll: true });
  }
}

export function CopyButton({ value, label }: CopyButtonProps) {
  const t = useT();
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");

  const copy = useCallback(async () => {
    setState((await copyText(value)) ? "copied" : "failed");
  }, [value]);

  return (
    <button type="button" className="btn btn-sm" onClick={() => void copy()}>
      {state === "copied" ? <CheckIcon width={14} height={14} /> : <CopyIcon width={14} height={14} />}
      {state === "copied" ? t("common.copied") : state === "failed" ? t("common.copyFail") : (label ?? t("common.copy"))}
    </button>
  );
}
