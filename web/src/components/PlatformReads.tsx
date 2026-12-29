import { useEffect, useRef, useState } from "react";
import { platformRead, type PlatformAction, type PlatformReading } from "../api";
import "./platform-reads.css";
import Services from "./Services";
import SFTP from "./SFTP";
import { useT } from "../i18n";
import type { OnboardDevice } from "../types";

interface Props {
  device: OnboardDevice;
  busy: boolean;
  version?: string;
  names?: string[];
  act: (run: () => Promise<unknown>) => Promise<void>;
}

export default function PlatformReads({ device, busy, act, version, names = [] }: Props) {
  const t = useT();
  const [reading, setReading] = useState<PlatformReading>();
  const [dir, setDir] = useState("");
  const [page, setPage] = useState(0);
  const [filter, setFilter] = useState("");
  const [working, setWorking] = useState(false);
  const [message, setMessage] = useState("");
  const mounted = useRef(true);
  const lock = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const android = device.osFamily === "android";
  const desktop = device.osFamily === "macos" || device.osFamily === "windows";
  const disabled = busy || working;
  const run = async (action: PlatformAction, folder = "", name = "") => {
    if (disabled || lock.current) return;
    lock.current = true;
    setWorking(true);
    setMessage("");
    if (action !== "download") {
      setReading(undefined);
      setFilter("");
      setPage(0);
    }
    try {
      await act(async () => {
        const result = await platformRead(device, action, folder, name);
        if (!mounted.current) return;
        if (result.outcome !== "ok") {
          setMessage(t(result.outcome === "blocked" ? "sftp.blocked" : result.outcome === "large" ? "sftp.large" : "m7read.failed"));
          return;
        }
        if (action === "download" && result.files) {
          const bytes = Uint8Array.from(atob(result.files.data ?? ""), (x) => x.charCodeAt(0));
          const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
          const a = document.createElement("a");
          a.href = url;
          a.download = name;
          document.body.appendChild(a);
          a.click();
          a.remove();
          window.setTimeout(() => URL.revokeObjectURL(url), 30000);
          setMessage(t("sftp.done"));
        } else {
          setReading(result);
          setDir(folder);
        }
      });
    } catch {
      setMessage(t("m7read.failed"));
    } finally {
      setWorking(false);
      lock.current = false;
    }
  };
  const services = reading?.services?.filter((s) => s.name.toLowerCase().includes(filter.trim().toLowerCase()));
  const files = reading?.files;
  const count = services?.length ?? files?.entries?.length ?? 0;
  const size = 16;
  const start = page * size;
  return (
    <>
    <section className="wizard-block svc platform-reads" aria-label={t("m7read.title")}>
      <div className="svc-head">
        <h4 className="block-title">{t("m7read.title")}</h4>
        <bdi>{android ? "ADB · TLS" : "SSH"}</bdi>
      </div>
      <p className="hint">{t("m7read.scope")}</p>
      {android && <p className="hint"><bdi>Download/HomeTower/ · TXT, CSV, JSON, LOG · ≤ 64 KiB</bdi></p>}
      {desktop && !version && <p className="hint">SFTP · {t("sftp.home")} · ≤ 8 MiB</p>}
      <div className="svc-actions">
        <button className="btn btn-sm" type="button" disabled={disabled} onClick={() => void run("inspect")}>{t("m7read.inspect")}</button>
        {desktop && !version && <button className="btn btn-sm" type="button" disabled={disabled} onClick={() => void run("services")}>{t("svc.list")}</button>}
        {((desktop && !version) || android) && <button className="btn btn-sm" type="button" disabled={disabled} onClick={() => void run("list")}>{t("m7read.files")}</button>}
      </div>
      <span role="status">{working ? t("svc.working") : message}</span>
      {reading && !files && !services && (
        <div className="svc-result">
          {reading.cores !== undefined && <p>CPU × {reading.cores} · {t("readout.memory")} {reading.memoryMiB} MiB · {t("m2.uptime")} {reading.uptime} s</p>}
          <p>{t("m2.tools")} · {reading.tools?.join(" · ") || t("common.empty")}</p>
        </div>
      )}
      {(files?.limited || reading?.limited) && <p>{t("sftp.limited")}</p>}
      {count > size && <div className="svc-actions">
        <button className="btn btn-sm" type="button" disabled={disabled || !page} onClick={() => setPage(page - 1)}>{t("module.prev")}</button>
        <span>{page + 1} / {Math.ceil(count / size)}</span>
        <button className="btn btn-sm" type="button" disabled={disabled || start + size >= count} onClick={() => setPage(page + 1)}>{t("module.next")}</button>
      </div>}
      {services && (
        <div className="svc-list">
          <label className="field">
            <span>{t("svc.filter")} · {services.length}</span>
            <input className="input" value={filter} onChange={(e) => { setFilter(e.target.value); setPage(0); }} />
          </label>
          <ul className="svc-grid">
            {services.slice(start, start + size).map((s) => <li className="svc-row" key={s.name} data-state={s.state === "active" ? "0" : s.state === "inactive" ? "1" : "2"}>
              <bdi>{s.name}</bdi>
              <span>{t(s.state === "active" ? "code.active" : s.state === "inactive" ? "code.inactive" : "common.unknown")}</span>
            </li>)}
          </ul>
          {!services.length && <p>{t("common.empty")}</p>}
        </div>
      )}
      {files && (
        <div className="svc-list">
          {!android && <div className="svc-actions">
            <button className="btn btn-sm" type="button" disabled={disabled || !dir}
              onClick={() => void run("list", dir.split("/").slice(0, -1).join("/"))}>↑ ..</button>
            <bdi>{t("sftp.home")}/{dir}</bdi>
          </div>}
          {!files.entries?.length && <p>{t("common.empty")}</p>}
          <ul className="svc-grid">
            {files.entries?.slice(start, start + size).map((entry) => <li className="svc-row" key={entry.name}>
              {entry.kind === "folder" ?
                <button className="btn btn-sm" type="button" disabled={disabled} onClick={() => void run("list", [dir, entry.name].filter(Boolean).join("/"))}>
                  <bdi>{entry.name}/</bdi>
                </button> :
                <>
                  <bdi>{entry.name}</bdi>
                  {entry.kind === "blocked" ? <span>{t("sftp.blocked")}</span> :
                    <button className="btn btn-sm" type="button" disabled={disabled} onClick={() => void run("download", dir, entry.name)}>{t("files.download")}</button>}
                </>
              }
            </li>)}
          </ul>
        </div>
      )}
    </section>
    {desktop && version && (
      <>
        <Services key={"services:" + version} device={device} names={names} version={version} busy={disabled} act={act} />
        <SFTP key={"sftp:" + version} device={device} version={version} busy={disabled} act={act} />
      </>
    )}
    </>
  );
}
