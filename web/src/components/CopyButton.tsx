import { useCallback, useState } from "react";
import { useT } from "../i18n";
import { CheckIcon, CopyIcon } from "./Icons";

interface CopyButtonProps {
  value: string;
  label?: string;
}

/** CopyButton copies a command with the clipboard API and falls back to a
 *  hidden buffer, so the console never needs an inline style. */
export function CopyButton({ value, label }: CopyButtonProps) {
  const t = useT();
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");

  const copy = useCallback(async () => {
    try {
      if (navigator.clipboard !== undefined) {
        await navigator.clipboard.writeText(value);
        setState("copied");
        return;
      }
      const buffer = document.createElement("textarea");
      buffer.className = "copy-buffer";
      buffer.value = value;
      buffer.setAttribute("readonly", "readonly");
      document.body.appendChild(buffer);
      buffer.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(buffer);
      setState(ok ? "copied" : "failed");
    } catch {
      setState("failed");
    }
  }, [value]);

  return (
    <button type="button" className="btn btn-sm" onClick={() => void copy()}>
      {state === "copied" ? <CheckIcon width={14} height={14} /> : <CopyIcon width={14} height={14} />}
      {state === "copied" ? t("common.copied") : state === "failed" ? t("common.copyFail") : (label ?? t("common.copy"))}
    </button>
  );
}
