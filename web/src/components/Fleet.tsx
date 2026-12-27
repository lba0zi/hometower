import { Beacon, type BeaconOptions } from "../beacon/Beacon";
import { useRef, useState, type ReactNode } from "react";
import { useT } from "../i18n";
import type { Device, OnboardDevice } from "../types";
import { labelFor } from "./CodeLabel";
import { StationID } from "./BrandMark";
import { Hardware } from "./Hardware";

export function Fleet<D extends Device | OnboardDevice>({
  devices: filtered,
  beacon,
  pins,
  pin,
  reveal,
  query,
  search,
  render,
  kind,
  busy,
  selected,
  choose,
  working,
  empty,
}: {
  beacon?: BeaconOptions;
  pins: string[];
  pin: (ids: string[]) => void;
  reveal?: string;
  devices: D[];
  query: string;
  search: (text: string) => void;
  render: (device: D) => ReactNode;
  kind: (device: D) => string | undefined;
  busy: boolean;
  selected: string;
  choose: (id: string) => void;
  working?: string;
  empty: string;
}) {
  const t = useT();
  const devices = [...filtered].sort((a, b) => Number(pins.includes(b.id)) - Number(pins.includes(a.id)));
  const [open, setOpen] = useState(!!reveal && selected === reveal);
  const [lastReveal, setLastReveal] = useState(reveal);
  if (reveal !== lastReveal) {
    setLastReveal(reveal);
    if (reveal && reveal === selected) setOpen(true);
  }
  const [back, setBack] = useState(false);
  const opener = useRef<HTMLButtonElement | null>(null);
  const [initial] = useState(() => devices[0]?.id);
  const current = devices.find((d) => d.id === (selected || initial)) ?? devices[0];
  const close = () => {
    setOpen(false);
    requestAnimationFrame(() =>
      (opener.current ?? document.querySelector<HTMLButtonElement>(".unit[aria-pressed=true]"))?.focus(),
    );
  };
  if (beacon && !current && !query) {
    return (
      <div className="bench first-use">
        <StationID light={beacon.day} />
        <p className="empty">{empty}</p>
        {beacon.discover && (
          <button className="btn btn-primary" type="button" onClick={beacon.discover}>
            {t("ui.discovery")} →
          </button>
        )}
      </div>
    );
  }
  if (beacon && current) {
    return (
      <Beacon
        options={beacon}
        devices={devices}
        current={current}
        busy={busy}
        select={choose}
        kind={kind}
        inspect={() => {
          choose(current.id);
          setOpen(true);
          beacon.list();
          requestAnimationFrame(() =>
            document
              .querySelector<HTMLElement>(window.matchMedia("(max-width: 940px)").matches ? ".inspect .return" : ".inspect .pin")
              ?.focus({ preventScroll: true }),
          );
        }}
      />
    );
  }
  return (
    <div className="bench" data-open={open && !!current}>
      <section className="roster">
        <label className="search">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="10" cy="10" r="7" />
            <path d="M15 15L22 22" />
          </svg>
          <input
            type="search"
            aria-label={t("ui.search")}
            placeholder={t("ui.search")}
            value={query}
            onChange={(e) => search(e.target.value)}
          />
          <span className="mono">{devices.length}</span>
        </label>
        {!devices.length && <p className="empty">{empty}</p>}
        {devices.map((device, index) => {
          const local = "alias" in device;
          return (
            <button
              type="button"
              key={device.id}
              className="unit"
              aria-pressed={device.id === current?.id}
              disabled={busy}
              onClick={(e) => {
                opener.current = e.currentTarget;
                setBack(index < devices.indexOf(current ?? device));
                choose(device.id);
                setOpen(true);
                requestAnimationFrame(() => {
                  if (window.matchMedia("(max-width: 940px)").matches) {
                    document.querySelector<HTMLElement>(".inspect .return")?.focus({ preventScroll: true });
                    window.scrollTo(0, 0);
                  }
                });
              }}
            >
              <Hardware kind={kind(device)} online={device.reachability === "online"} />
              <span>
                <b>
                  {pins.includes(device.id) && <span className="star">★ </span>}
                  {local ? device.alias : device.hostname || device.code}
                </b>
                <small>
                  {device.address}
                  {local && device.group ? "  ·  " + device.group : ""}
                </small>
              </span>
              <span className="state">
                <span className={device.reachability}>
                  <i />
                  {device.reachability === "online"
                    ? t("dev.online")
                    : device.reachability === "offline"
                      ? t("dev.offline")
                      : t("dev.unknownReach")}
                </span>
                <small>{local && device.paused ? t("detail.paused") : labelFor(t, "adoption", device.adoption)}</small>
              </span>
              <span aria-hidden="true">›</span>
            </button>
          );
        })}
      </section>
      {current && (
        <aside
          className="inspect"
          onKeyDown={(e) => {
            if (
              e.key === "Escape" &&
              !e.nativeEvent.isComposing &&
              open &&
              window.matchMedia("(max-width: 940px)").matches
            )
              close();
          }}
        >
          <button type="button" className="btn return" onClick={close}>
            ← {t("dev.title")}
          </button>
          <div key={current.id} className={back ? "sheet back" : "sheet"} data-working={working === current.id}>
            <div className="plate">
              <div className="plate-head">
                <span className="mono">{current.code}</span>
                <button
                  type="button"
                  className="pin"
                  title={t("ui.pin")}
                  aria-label={t("ui.pin")}
                  aria-pressed={pins.includes(current.id)}
                  onClick={() =>
                    pin(pins.includes(current.id) ? pins.filter((id) => id !== current.id) : [...pins, current.id])
                  }
                >
                  {pins.includes(current.id) ? "★" : "☆"}
                </button>
              </div>
              <Hardware kind={kind(current)} online={current.reachability === "online"} />
            </div>
            {render(current)}
          </div>
        </aside>
      )}
    </div>
  );
}
