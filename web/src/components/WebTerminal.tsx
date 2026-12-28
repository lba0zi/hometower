import { useEffect, useRef, useState } from "react";
import { terminalRequest } from "../api";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";
import "./terminal.css";

type State = "off" | "pending" | "review" | "connecting" | "ready" | "failed" | "closed" | "idle";
type Props = { device: OnboardDevice; version: string; busy: boolean };
export default function WebTerminal({ device, version, busy }: Props) {
  const t = useT();
  const [lineMode, setLineMode] = useState(false);
  const [state, set] = useState<State>("off");
  const field = useRef<HTMLInputElement>(null);
  function submitLine() {
    const el = field.current;
    if (!el) return;
    sendKey.current(el.value + "\n");
    el.value = "";
    el.focus();
  }
  const screen = useRef<HTMLDivElement>(null);
  const current = useRef<AbortController | null>(null);
  const ticket = useRef("");
  const sendKey = useRef<(s: string) => void>(() => {});
  const active = state === "connecting" || state === "ready";
  function stop(next: State) {
    current.current?.abort();
    current.current = null;
    ticket.current = "";
    set(next);
  }
  useEffect(() => {
    const hide = () => stop("closed");
    window.addEventListener("pagehide", hide);
    return () => {
      window.removeEventListener("pagehide", hide);
      current.current?.abort();
    };
  }, []);
  useEffect(() => {
    if (state !== "review") return;
    const timer = setTimeout(() => stop("closed"), 60000);
    return () => clearTimeout(timer);
  }, [state]);
  async function preview() {
    const ctrl = new AbortController();
    current.current = ctrl;
    set("pending");
    try {
      const f = await (await terminalRequest(device.id, { action: "preview", version }, ctrl.signal)).json();
      if (ctrl.signal.aborted) return;
      if (!f.token) throw Error();
      ticket.current = f.token;
      set("review");
    } catch {
      if (!ctrl.signal.aborted) stop("failed");
    }
  }
  async function open() {
    const signal = current.current?.signal;
    const host = screen.current;
    if (!signal || !host || !ticket.current) return;
    const confirm = ticket.current;
    ticket.current = "";
    setLineMode(false);
    set("connecting");
    try {
      const [{ Terminal }, { FitAddon }] = await Promise.all([
        import("@xterm/xterm"),
        import("@xterm/addon-fit"),
        import("@xterm/xterm/css/xterm.css"),
      ]);
      if (signal.aborted) return;
      const term = new Terminal({
        cursorBlink: !matchMedia("(prefers-reduced-motion: reduce)").matches,
        cursorStyle: "block",
        fontFamily: "monospace",
        fontSize: 14,
        scrollback: 2000,
        allowProposedApi: false,
        theme: { background: "#020906", foreground: "#a6ffba", cursor: "#ff943c", selectionBackground: "#236e49" },
      });
      const fit = new FitAddon();
      term.loadAddon(fit);
      let token = "",
        pending = 0;
      let queue = Promise.resolve();
      function send(body: object) {
        if (!token || signal?.aborted) return;
        if (++pending > 64) {
          stop("failed");
          return;
        }
        queue = queue
          .then(async () => {
            if (signal?.aborted) return;
            await terminalRequest(device.id, { ...body, token }, signal);
            pending--;
          })
          .catch(() => {
            if (!signal?.aborted) stop("failed");
          });
      }
      const resize = () => {
        const size = fit.proposeDimensions();
        if (size && size.cols >= 2 && size.rows > 0) term.resize(Math.min(500, size.cols), Math.min(200, size.rows));
      };
      const observer = new ResizeObserver(resize);
      signal.addEventListener(
        "abort",
        () => {
          observer.disconnect();
          sendKey.current = () => {};
          term.dispose();
          host.replaceChildren();
        },
        { once: true },
      );
      // Block clipboard escape sequences even if browser integration is added later.
      term.parser.registerOscHandler(52, () => true);
      term.open(host);
      resize();
      const input = (s: string) => {
        const bytes = new TextEncoder().encode(s);
        if (bytes.length > 65536) {
          stop("failed");
          return;
        }
        for (let i = 0; i < bytes.length; i += 8192)
          send({ action: "input", data: btoa(String.fromCharCode(...bytes.subarray(i, i + 8192))) });
      };

      const res = await terminalRequest(
        device.id,
        { action: "open", version, token: confirm, cols: term.cols, rows: term.rows },
        signal,
      );
      if (!res.body) throw Error();
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let rest = "";
      while (!signal.aborted) {
        const { done, value } = await reader.read();
        if (done) break;
        const lines = (rest + value).split("\n");
        rest = lines.pop() ?? "";
        for (const line of lines) {
          if (signal.aborted) return;
          const f = JSON.parse(line);
          if (f.state === "ready" && f.token) {
            token = f.token;
            set("ready");
            observer.observe(host);
            resize();
            if (f.line) {
              setLineMode(true);
              term.options.convertEol = true;
              term.options.disableStdin = true;
              sendKey.current = input;
              continue;
            }
            term.onData(input);
            term.onResize(({ cols, rows }) => send({ action: "resize", cols, rows }));
            send({ action: "resize", cols: term.cols, rows: term.rows });
            term.focus();
            sendKey.current = (s) => {
              input(s);
              term.focus();
            };
          } else if (f.state === "output") {
            const bytes = Uint8Array.from(atob(f.data ?? ""), (c) => c.charCodeAt(0));
            await new Promise<void>((resolve) => term.write(bytes, resolve));
          } else if (f.state !== "ping") {
            stop(f.state === "idle" ? "idle" : f.state === "closed" ? "closed" : "failed");
            return;
          }
        }
      }
      if (!signal.aborted) stop("closed");
    } catch {
      if (!signal.aborted) stop("failed");
    }
  }
  return (
    <section className="wizard-block ht-pty">
      <div className="svc-head">
        <h4 className="block-title">{t("pty.title")}</h4>
        <bdi>HT–84 / SSH</bdi>
      </div>
      <div className="svc-actions">
        <bdi>
          {device.username}@{device.address}:{device.port}
        </bdi>
        <span role="status">{state !== "off" && state !== "review" && t(`pty.${state}`)}</span>
        {active ? (
          <button type="button" className="btn btn-sm" onClick={() => stop("closed")}>
            {t("pty.disconnect")}
          </button>
        ) : (
          state !== "review" && (
            <button type="button" className="btn btn-sm" disabled={busy || state === "pending"} onClick={preview}>
              {t("pty.connect")}
            </button>
          )
        )}
      </div>
      {state === "review" && (
        <div className="svc-confirm" role="alert">
          <strong>
            {device.alias} ·{" "}
            <bdi>
              {device.username}@{device.address}:{device.port}
            </bdi>
          </strong>
          <p>{t("pty.warn")}</p>
          <div className="svc-actions">
            <button type="button" className="btn btn-sm" onClick={() => stop("off")}>
              {t("common.cancel")}
            </button>
            <button type="button" className="btn btn-sm" disabled={busy} onClick={open}>
              {t("svc.confirm")}
            </button>
          </div>
        </div>
      )}
      <div hidden={!active} className="ht-glass" ref={screen} />
      {state === "ready" && lineMode && (
        <div>
          <p className="hint">{t("pty.line")}</p>
          <div className="svc-actions">
            <input
              className="input"
              ref={field}
              autoComplete="off"
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="off"
              aria-label={t("pty.send")}
              maxLength={2000}
              placeholder="$"
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  submitLine();
                }
              }}
            />
            <button type="button" className="btn btn-sm" onClick={submitLine}>
              {t("pty.send")}
            </button>
          </div>
        </div>
      )}
      {state === "ready" && !lineMode && (
        <div className="svc-actions">
          {[
            ["Esc", "\x1b"],
            ["Tab", "\t"],
            ["Ctrl+C", "\x03"],
            ["↑", "\x1b[A"],
            ["↓", "\x1b[B"],
            ["←", "\x1b[D"],
            ["→", "\x1b[C"],
          ].map(([key, seq]) => (
            <button key={key} type="button" className="btn btn-sm" onClick={() => sendKey.current(seq!)}>
              {key}
            </button>
          ))}
        </div>
      )}
      <p className="hint">{t("pty.hint")}</p>
    </section>
  );
}
