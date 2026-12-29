import { parse as parseToml } from "smol-toml";
import { parseAllDocuments } from "yaml";
import { useMemo, useRef, useState } from "react";
import { useT } from "../i18n";

export function validConfig(name: string, text: string) {
  const body = text.replace(/^\uFEFF/, "");
  try {
    if (/\.json$/i.test(name)) JSON.parse(body);
    else if (/\.toml$/i.test(name)) parseToml(body, { maxDepth: 64, integersAsBigInt: "asNeeded" });
    else if (/\.ya?ml$/i.test(name)) {
      // Validate documents without materializing user-controlled aliases.
      return parseAllDocuments(body, { prettyErrors: false, logLevel: "silent" })
        .every((doc) => !doc.errors.length);
    } else if (/\.ini$/i.test(name)) {
      // Basic INI syntax only. Preserve comments, duplicate keys and sections.
      return body.split(/\r?\n/).every((raw) => {
        const line = raw.trim();
        if (!line || /^[#;]/.test(line)) return true;
        if (line.startsWith("[")) return /^\[[^\]]+\]\s*(?:[#;].*)?$/.test(line) && !!line.slice(1, line.indexOf("]")).trim();
        return line.search(/[=:]/) > 0;
      });
    }
    return true;
  } catch {
    return false;
  }
}

export function highlight(text: string) {
  // Render as React text, never as markup. Cap token count for large files.
  const parts = text.split(/(#[^\n]*|;[^\n]*|"[^"\n]*"|'[^'\n]*'|\b(?:true|false|null|\d+)\b|[=:])/g);
  if (parts.length > 6000) return text;
  return parts.map((p, i) =>
    i % 2 === 0 ? (
      p
    ) : (
      <span key={i} className={/^[#;]/.test(p) ? "ft-muted" : /^[=:]/.test(p) ? "ft-warn" : "ft-token"}>
        {p}
      </span>
    ),
  );
}

export default function ConfigEditor({
  name,
  text,
  change,
  disabled,
  readOnly,
}: {
  name: string;
  text: string;
  change: (s: string) => void;
  disabled: boolean;
  readOnly: boolean;
}) {
  const t = useT();
  const [line, setLine] = useState("1");
  const [find, setFind] = useState("");
  const [replace, setReplace] = useState("");
  const [preview, setPreview] = useState(false);
  const input = useRef<HTMLTextAreaElement>(null);
  const gutter = useRef<HTMLPreElement>(null);
  const offsets = useMemo(() => {
    const a = [0];
    for (let i = 0; i < text.length; i++) if (text[i] === "\n") a.push(i + 1);
    return a;
  }, [text]);
  function select(pos: number, n: number) {
    const el = input.current;
    if (!el || pos < 0) return;
    el.focus();
    el.setSelectionRange(pos, pos + n);
    const index = text.slice(0, pos).split("\n").length;
    el.scrollTop = Math.max(0, (index - 2) * parseFloat(window.getComputedStyle(el).lineHeight));
    setLine(String(index));
  }
  function next() {
    const i = text.indexOf(find, input.current?.selectionEnd ?? 0);
    select(i < 0 ? text.indexOf(find) : i, find.length);
  }
  const matches = find ? text.split(find).length - 1 : 0;
  const canReplace = matches > 0 && text.length + (replace.length - find.length) * matches <= 262144;
  return (
    <>
      <div className="svc-actions ft-tools">
        <button type="button" className="btn btn-sm" aria-pressed={preview} onClick={() => setPreview(!preview)}>
          {t("vault.preview")}
        </button>
        {!preview && (
          <>
            <input
              type="number"
              className="input"
              aria-label={t("m3.line")}
              value={line}
              min={1}
              max={offsets.length}
              onChange={(e) => setLine(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-sm"
              disabled={offsets[Number(line) - 1] === undefined}
              onClick={() => select(offsets[Number(line) - 1] ?? 0, 0)}
            >
              {t("m3.line")} ↵
            </button>
            <input
              type="search"
              className="input"
              aria-label={t("m3.find")}
              placeholder={t("m3.find")}
              value={find}
              onChange={(e) => setFind(e.target.value)}
            />
            <button type="button" className="btn btn-sm" onClick={next} disabled={!matches}>
              {t("m3.find")} ({matches})
            </button>
            {!readOnly && (
              <>
                <input
                  className="input"
                  aria-label={t("m3.replace")}
                  value={replace}
                  onChange={(e) => setReplace(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!canReplace || disabled}
                  onClick={() => change(text.split(find).join(replace))}
                >
                  {t("m3.replace")}
                </button>
              </>
            )}
          </>
        )}
      </div>
      {!validConfig(name, text) && (
        <span role="alert" className="ft-warn">
          {t("m3.invalid")}
        </span>
      )}
      {preview ? (
        <pre className="ft-text">{highlight(text)}</pre>
      ) : (
        <div className="ft-code">
          <pre aria-hidden="true" ref={gutter}>
            {offsets.map((_, i) => i + 1).join("\n")}
          </pre>
          <textarea
            className="ft-text"
            wrap="off"
            ref={input}
            aria-label={t(readOnly ? "sftp.openText" : "sftp.edit")}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            value={text}
            readOnly={readOnly}
            disabled={disabled}
            onScroll={(e) => {
              if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop;
            }}
            onChange={(e) => change(e.target.value)}
          />
        </div>
      )}
    </>
  );
}
