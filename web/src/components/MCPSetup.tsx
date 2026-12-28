import { FormatPicker, formatConfig, type AgentFormat } from "./AgentFormat";
import { useRef, useState } from "react";
import { ApiError, prepareDefaultClient } from "../api";
import { useT, type Translate } from "../i18n";
import type { AgentClient, ClientInstructions } from "../types";
import { CopyButton, copyText } from "./CopyButton";
import { CheckIcon, CopyIcon } from "./Icons";
import { labelFor } from "./CodeLabel";

export function managementError(t: Translate, error: unknown) {
  if (error instanceof ApiError) {
    const code = error.payload.code;
    if (code === "mcp_credential_missing") return t("mcp.missing");
    if (code === "invalid_input" || code === "invalid_args") return t("code.invalid_args");
    if (code === "conflict") return t("code.conflict");
    if (typeof code === "string") {
      const label = labelFor(t, "result", code);
      if (label !== code) return label;
    }
  }
  return t("vault.panel.error");
}

export function MCPConfig({ info }: { info: ClientInstructions }) {
  const t = useT();
  const automatic = info.defaultConnection === true;
  // Only the browser needs this path. Do not read the file, persist the field
  // or send it to the server. Serialize it as a JSON value, not a shell string.
  const [path, setPath] = useState("");
  const file = path.trim();
  const invalid = !automatic && file !== "" && !/^(?:\/|[a-z]:[\\/])[^\r\n]+$/i.test(file);
  const filled = !automatic && file !== "" && !invalid && !!info.tokenFile;
  const [mode,setMode] = useState<AgentFormat>("JSON");
  const json = filled
    ? info.configText.replace(JSON.stringify(info.tokenFile), () => JSON.stringify(file))
    : info.configText;
  const configText = formatConfig(json,mode);
  return (
    <div className="mcp-config">
      <div className="section-head">
        <strong>{automatic || filled ? t("mcp.config") : t("mcp.template")}</strong>
        {info.clientState === "active" && !invalid && (
          <CopyButton key={configText} value={configText} label={automatic || filled ? t("mcp.copy") : t("mcp.copyTemplate")} />
        )}
      </div>
      <FormatPicker value={mode} change={setMode} />
      <p className="hint">{t("agent.merge")}</p>
      <p className="hint">{automatic ? t("mcp.storage") : t("mcp.file")}</p>
      {!automatic && (
        <label className="field">
          <span>{t("mcp.path")}</span>
          <input className="input" dir="ltr" spellCheck={false} autoComplete="off" value={path}
            placeholder={info.tokenFile} aria-invalid={invalid} onChange={event => setPath(event.target.value)} />
          {invalid && <span role="alert">{t("mcp.pathError")}</span>}
        </label>
      )}
      <pre className="code" tabIndex={0} dir="ltr">{configText}</pre>
      <p>{t("mcp.next")}</p>
      {!automatic && !file && info.command && (
        <details>
          <summary>{t("mcp.command")}</summary>
          <pre className="code" dir="ltr">{info.command}</pre>
        </details>
      )}
    </div>
  );
}

interface SetupProps {
  current?: AgentClient;
  busy: boolean;
  refresh: () => Promise<boolean>;
  grant: (id: string) => void;
}

export function MCPSetup({ current, busy, refresh, grant }: SetupProps) {
  const t = useT();
  const [mode,setMode] = useState<AgentFormat>("JSON");
  const [preparing, setPreparing] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<{id: string; copied: boolean; info: ClientInstructions}>();
  const trigger = useRef<HTMLButtonElement>(null);
  const copy = async () => {
    setPreparing(true);
    setError("");
    setResult(undefined);
    try {
      const { client, instructions } = await prepareDefaultClient();
      if (!trigger.current || !instructions.defaultConnection || instructions.clientState !== "active") return;
      const copied = await copyText(formatConfig(instructions.configText,mode));
      setResult({id: client.id, copied, info: instructions});
    } catch (cause) {
      setError(managementError(t, cause));
    } finally {
      setPreparing(false);
      void refresh();
    }
  };
  return (
    <div className="mcp-setup">
      <div className="mcp-quick">
        <svg className="mcp-link" viewBox="0 0 110 62" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <g strokeWidth="1" opacity=".75">
            <path d="M2 31h18m-12-6h12m-13 12h13m70-6h18m-18-6h11m-11 12h13"/>
            <ellipse cx="55" cy="31" rx="43" ry="16" transform="rotate(-23 55 31)" />
            <ellipse cx="55" cy="31" rx="49" ry="21" transform="rotate(-23 55 31)" strokeDasharray="60 6 2 4"/>
          </g>
          <path d="m39 23-9 8 9 8m32-16 9 8-9 8" strokeWidth="3"/>
          <path d="M44 26h9l-5 10h11l-4 6 12-15H56l4-7H48z" stroke="none" fill="currentColor"/>
          <circle cx="94" cy="13" r="3.5" stroke="none" fill="var(--signal)"/>
        </svg>
        <div>
          <strong>{t("mcp.default")}</strong>
          {current && <span className="mono"> {current.code}</span>}
          <p className="hint">{current?.paused ? t("mcp.paused") : t("mcp.storage")}</p>
          <FormatPicker value={mode} change={v=>{ setMode(v); setResult(undefined); }} disabled={preparing} />
          <p className="hint">{t("agent.merge")}</p>
        </div>
        <button className="btn btn-primary" type="button" ref={trigger}
          disabled={busy || preparing || current?.paused} onClick={() => void copy()}>
          {result?.copied ? <CheckIcon width={16} height={16} /> : <CopyIcon width={16} height={16} />}
          {preparing ? t("common.busy") : t("mcp.copy")}
        </button>
      </div>
      {error && <p className="notice warn" role="alert">{error}</p>}
      {result && !current?.paused && (!current || result.id === current.id) && (
        <div className="mcp-result">
          <p role="status">{result.copied ? t("common.copied") : t("common.copyFail")} · {t("mcp.next")}</p>
          <details open={!result.copied}>
            <summary>{t("mcp.config")}</summary>
            <pre className="code" tabIndex={0} dir="ltr">{formatConfig(result.info.configText,mode)}</pre>
            <CopyButton value={formatConfig(result.info.configText,mode)} label={t("mcp.copy")} />
          </details>
          {current && <a className="btn btn-sm" href="#grant" onClick={() => grant(current.id)}>{t("grant.title")} ↓</a>}
        </div>
      )}
    </div>
  );
}
