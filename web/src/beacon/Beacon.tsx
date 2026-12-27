import { DeviceStatus, deviceStatus, isConnected, needsSetup } from "../components/DeviceStatus";
import { memo, useId, useLayoutEffect, useRef, useState, type PointerEvent } from "react";
import { InspectionReadout } from "./InspectionReadout";
import { InspectAll, QuickInspection, type CardInspections } from "../components/QuickInspection";
import { useT } from "../i18n";
import type { Device, OnboardDevice } from "../types";
import { StationID } from "../components/BrandMark";
import { Hardware } from "../components/Hardware";
import { RadarIcon, ServerIcon } from "../components/Icons";
import { nearest, position, slots, wrap } from "./optics";
import { connectTransmission } from "./transmission";

// Pointer movement over the device dial only changes the readout.
const Broadcast = memo(StationID);

export interface BeaconOptions {
  day: boolean;
  motion: boolean;
  stopped: boolean;
  cardChecks?: CardInspections;
  scanning?: boolean;
  discover?: () => void;
  scan?: () => void;
  list: (map?: boolean) => void;
}
type Unit = Device | OnboardDevice;
function name(d: Unit) {
  return ("alias" in d ? d.alias : d.hostname) || d.code;
}
function label(d: Unit) {
  const prefix = d.code + " · ",
    title = name(d);
  return title.toLowerCase().startsWith(prefix.toLowerCase()) && title.length > prefix.length
    ? title.slice(prefix.length)
    : title;
}
function slot(i: number, n: number) {
  const order =
    n === 1
      ? [0]
      : n === 2
        ? [0, 1]
        : n === 3
          ? [0, 1, 3]
          : n === 4
            ? [0, 1, 3, 4]
            : n === 5
              ? [0, 1, 2, 4, 5]
              : [0, 1, 2, 3, 4, 5];
  return slots[order[i]!]!;
}
export function Beacon<D extends Unit>({
  devices,
  options,
  current,
  select,
  inspect,
  kind,
  busy,
}: {
  devices: D[];
  options: BeaconOptions;
  current: D;
  select: (id: string) => void;
  inspect: () => void;
  kind: (device: D) => string | undefined;
  busy: boolean;
}) {
  const t = useT();
  const readoutId = useId();
  const [grid, setGrid] = useState(false);
  const [pure, setPure] = useState(
    () => typeof window !== "undefined" && new URLSearchParams(window.location.search).get("points") === "1",
  );
  const root = useRef<HTMLElement>(null),
    el = useRef<HTMLDivElement>(null);
  const count = devices.length,
    index = devices.indexOf(current),
    start = Math.floor(index / 6) * 6;
  const managed = devices.filter((d) => d.adoption === "managed").length;
  const pending = devices.filter(needsSetup).length;
  const group = devices.slice(start, start + 6);
  const bearing = slot(index - start, group.length);
  const reduced = () =>
    !options.motion ||
    matchMedia("(prefers-reduced-motion: reduce), (update: slow)").matches ||
    navigator.hardwareConcurrency <= 2;
  const [spin, setSpin] = useState(0);
  const [aimed, setAimed] = useState<number | null>(null);
  const pointerAngle = useRef<number | null>(null);
  const transmission = useRef<ReturnType<typeof connectTransmission> | null>(null);
  // Theme changes replace the SVG's light-dependent layers.
  useLayoutEffect(() => {
    if (!el.current) return;
    const controller = connectTransmission(el.current);
    transmission.current = controller;
    return () => {
      controller.dispose();
      transmission.current = null;
    };
  }, [options.day]);
  useLayoutEffect(() => {
    transmission.current?.update({
      selected: current.id,
      bearing,
      aimed,
      spin,
      pure,
      grid,
      motion: options.motion,
      stopped: options.stopped,
      scanning: !!options.scanning,
    });
  });

  function pointAt(value: number | null) {
    pointerAngle.current = value;
    setAimed(value);
  }
  const drag = useRef<{ id: number; x: number; origin: number; deck: boolean; moved: boolean }>(null);
  const ignore = useRef(false),
    wheel = useRef(-1000);
  const before = useRef(new Map<string, DOMRect>());
  function step(n: number) {
    if ((!busy || options.scanning) && count > 1) select(devices[wrap(index + n, count)]!.id);
  }
  function expand(open: boolean) {
    const bounds = before.current;
    bounds.clear();
    ignore.current = false;
    pointAt(null);
    drag.current = null;
    if (!reduced())
      root.current?.querySelectorAll<HTMLElement>(".b-slot").forEach((e) => {
        if (e.dataset.pos !== "out" && e.offsetWidth) bounds.set(e.dataset.slot!, e.getBoundingClientRect());
      });
    setGrid(open);
  }
  useLayoutEffect(() => {
    const list = root.current?.querySelectorAll<HTMLElement>(".b-slot");
    if (!list || !before.current.size) return;
    list.forEach((item, i) => {
      const first = before.current.get(item.dataset.slot!);
      const last = item.getBoundingClientRect();
      if (!last.width || !item.animate) return;
      const dx = first ? first.left + first.width / 2 - last.left - last.width / 2 : 0,
        dy = first ? first.top + first.height / 2 - last.top - last.height / 2 : 35;
      item.animate(
        [
          {
            translate: dx + "px " + dy + "px",
            scale: first ? String(first.width / last.width) : ".78",
            opacity: first ? 0.86 : 0,
          },
          { translate: "0 0", scale: "1", opacity: 1 },
        ],
        { duration: 525, delay: minDelay(i), fill: "backwards", easing: "cubic-bezier(.18,.82,.21,1)" },
      );
    });
    before.current.clear();
  }, [grid]);
  function togglePoints() {
    drag.current = null;
    pointAt(null);
    ignore.current = false;
    setPure(!pure);
  }
  function aim(e: PointerEvent<HTMLDivElement>) {
    if (!el.current) return;
    const r = el.current.getBoundingClientRect();
    if (pure) {
      const d = drag.current;
      if (d) setSpin(d.origin + ((e.clientX - d.x) * Math.PI * 2) / Math.min(r.width, 680));
      return;
    }
    const x = (e.clientX - r.x - r.width / 2) / (r.width * (r.width < 761 ? 0.325 : 0.287)),
      y = (e.clientY - r.y - r.height * 0.526) / (0.313 * r.height);
    if (Math.hypot(x, y) < 0.19) return;
    pointAt((Math.atan2(x, -y) * 180) / Math.PI);
  }
  function down(e: PointerEvent<HTMLDivElement>, deck: boolean) {
    if (e.button || !e.isPrimary || (busy && !options.scanning) || grid) return;
    ignore.current = false;
    drag.current = {
      id: e.pointerId,
      x: e.clientX,
      origin: pure ? spin : index,
      deck,
      moved: false,
    };
    if (!deck || e.currentTarget.classList.contains("b-dial")) e.currentTarget.setPointerCapture(e.pointerId);
    if (!deck) aim(e);
  }
  function move(e: PointerEvent<HTMLDivElement>) {
    const d = drag.current;
    if (!d || e.pointerId !== d.id || (busy && !options.scanning)) return;
    if (!d.deck) {
      aim(e);
      return;
    }
    const dx = d.x - e.clientX;
    if (!d.moved && Math.abs(dx) < 6) return;
    d.moved = true;
    ignore.current = true;
    e.currentTarget.setPointerCapture(e.pointerId);
    const n = wrap(d.origin + Math.round(dx / Math.min(140, e.currentTarget.clientWidth * 0.23)), count);
    if (n !== index) select(devices[n]!.id);
  }
  function finish(e: PointerEvent<HTMLDivElement>) {
    // Touch starts with implicit capture on the child button. Its loss bubbles
    // as the deck takes over and must not terminate the horizontal gesture.
    if (e.type === "lostpointercapture" && e.target !== e.currentTarget) return;
    const d = drag.current;
    if (!d || d.id !== e.pointerId) return;
    const a = pointerAngle.current;
    pointAt(null);
    drag.current = null;
    if (pure || e.type !== "pointerup" || d.deck || a === null || (busy && !options.scanning)) return;
    const n = nearest(
      a,
      group.map((_, i) => slot(i, group.length)),
    );
    select(group[n]!.id);
  }
  const gestures = {
    onPointerMove: move,
    onPointerUp: finish,
    onPointerCancel: finish,
    onLostPointerCapture: finish,
  };
  return (
    <section
      ref={root}
      className="beacon"
      data-grid={grid}
      data-pure={pure}
      data-stop={options.stopped}
      onKeyDown={(e) => {
        if (e.key === "Escape" && pure) {
          togglePoints();
          root.current?.querySelector<HTMLButtonElement>(".b-focus")?.focus();
          return;
        }
        if (e.key === "Escape" && grid) {
          expand(false);
          root.current?.querySelector<HTMLButtonElement>(".b-grid")?.focus();
        }
        if (!grid && (e.key === "ArrowRight" || e.key === "ArrowLeft")) {
          e.preventDefault();
          const dir = e.key === "ArrowRight" ? 1 : -1;
          if (pure) {
            setSpin((angle) => angle + (dir * Math.PI) / 12);
          } else step(dir);
        }
      }}
    >
      <header className="b-head">
        <div className="b-heading">
          <div className="b-index" aria-hidden="true">
            CH. {String(index + 1).padStart(2, "0")} / {String(count).padStart(2, "0")}
          </div>
          <h2>{t(pure ? "beacon.points" : "beacon.title")}</h2>
          <div className="b-numbers">
            <span><b>{String(count).padStart(2, "0")}</b> {t("stat.policy.devices")}</span>
            <span className="b-managed"><b>{managed}</b> {t("dev.adoption.managed")}</span>
            {pending > 0 && <span className="b-pending"><b>{pending}</b> {t("dev.notManaged")}</span>}
            <span className="b-online"><b>{devices.filter(isConnected).length}</b> {t("dev.online")}</span>
          </div>
        </div>
        <div className="b-tools">
          {!grid && (
            <button
              type="button"
              className="b-focus"
              aria-pressed={pure}
              title={t(pure ? "beacon.back" : "beacon.points")}
              aria-label={t(pure ? "beacon.back" : "beacon.points")}
              onClick={togglePoints}
            >
              <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
                {pure ? (
                  <path d="M5 5l14 14M5 19 19 5" stroke="currentColor" strokeWidth="1.7" />
                ) : (
                  <g fill="currentColor">
                    {Array.from({ length: 9 }, (_, i) => (
                      <circle
                        key={i}
                        cx={5 + (i % 3) * 7}
                        cy={5 + Math.floor(i / 3) * 7}
                        r={i === 4 ? 2.4 : 1.55}
                      />
                    ))}
                  </g>
                )}
              </svg>
            </button>
          )}
          <button
            type="button"
            className="b-grid"
            aria-label={t(grid ? "beacon.stack" : "beacon.grid")}
            aria-pressed={grid}
            title={t(grid ? "beacon.stack" : "beacon.grid")}
            onClick={() => expand(!grid)}
          >
            <svg
              viewBox="0 0 24 24"
              width="18"
              height="18"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.55"
              aria-hidden="true"
            >
              {grid ? (
                <path d="m2 8 10-5 10 5-10 5L2 8zm0 5 10 5 10-5M2 17l10 5 10-5" />
              ) : (
                <path d="M3 3h7v7H3zm11 0h7v7h-7zM3 14h7v7H3zm11 0h7v7h-7z" />
              )}
            </svg>
          </button>
          <button type="button" className="b-list" onClick={() => options.list()} aria-label={t("dev.title")}>
            <ServerIcon width={17} height={17} />
            <span>{t("dev.title")}</span>
          </button>
          <button type="button" className="b-links" onClick={() => options.list(true)}
            aria-label={t("topo.title")} title={t("topo.title")}>
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true">
              <path d="M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4M5 16v-4h14v4"/>
            </svg>
            <span>{t("topo.title")}</span>
          </button>
          {options.discover && (
            <button
              type="button"
              className="b-scan"
              disabled={busy || options.scanning || options.stopped}
              aria-label={t(options.scan ? "disc.scan" : "ui.discovery")}
              onClick={options.scan || options.discover}
            >
              <RadarIcon width={18} height={18} />
              <span>{t(options.scanning ? "ui.scan" : options.scan ? "disc.scan" : "ui.discovery")}</span>
            </button>
          )}
        </div>
        {options.cardChecks && !pure && <InspectAll checks={options.cardChecks} />}
      </header>
      <div ref={el} className="b-sea" inert={grid}>
        <div className="b-transmission">
          <Broadcast light={options.day} live />
        </div>
        <div className="b-graticule" aria-hidden="true">
          <i />
          <i />
          <i />
          <i />
        </div>
        {pure && <div className="b-instruction">{t("beacon.rotate")}</div>}
        <div
          className="b-steer"
          tabIndex={pure ? 0 : undefined}
          role={pure ? "group" : undefined}
          aria-label={pure ? t("beacon.rotate") : undefined}
          onPointerDown={(e) => down(e, false)}
          {...gestures}
        />
        <div className="b-points">
          {group.map((d, i) => {
            const status = deviceStatus(t, d);
            const alpha = slot(i, group.length);
            const [x, y] = position(alpha, 1000, 1000),
              mobile = position(alpha, 500, 500);
            return (
              <button
                type="button"
                key={d.id}
                disabled={busy && !options.scanning}
                ref={(node) => {
                  if (node) {
                    node.style.left = x / 10 + "%";
                    node.style.top = y / 10 + "%";
                    node.style.setProperty("--mx", mobile[0] / 5 + "%");
                    node.style.setProperty("--my", mobile[1] / 5 + "%");
                  }
                }}
                className="b-marker"
                data-line={
                  alpha === 90 || alpha === 270 ? "middle" : alpha === 315 || alpha === 45 ? "upper" : "lower"
                }
                data-side={x < 500 ? "west" : "east"}
                data-link={status.state}
                aria-pressed={d.id === current.id}
                title={[name(d), d.code, status.text].join(" · ")}
                aria-label={[name(d), d.code, status.text].join(" · ")}
                onClick={() => select(d.id)}
              >
                <span className="b-marker-label">
                  <strong>{label(d)}</strong>
                  <DeviceStatus status={status} />
                </span>
              </button>
            );
          })}
        </div>
        <div className="b-dial" onPointerDown={(e) => down(e, true)} {...gestures}>
          <output aria-hidden="true" />
          <span>{t("beacon.drag")}</span>
        </div>
      </div>
      <div className="b-bottom">
        <div
          className="b-cards"
          {...gestures}
          onPointerDown={(e) => down(e, true)}
          onWheel={(e) => {
            if (
              grid ||
              busy ||
              performance.now() - wheel.current < 285 ||
              Math.abs(e.deltaX) + Math.abs(e.deltaY) < 3
            )
              return;
            wheel.current = performance.now();
            step(Math.sign(Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY));
          }}
        >
          {devices.map((d, i) => {
            let pos = i - index;
            if (count > 4 && Math.abs(pos) > count / 2) pos += pos > 0 ? -count : count;
            const out = Math.abs(pos) > 2;
            if (!grid && out) return null;
            const focused = d.id === current.id;
            const status = deviceStatus(t, d);
            const card = "alias" in d && d.adoption === "managed" && d.protocol === "ssh" ? d.inspectionCard : undefined;
            const description = card ? readoutId + "-" + i : undefined;
            return (
              <div className="b-slot" key={d.id} data-slot={d.id} data-link={status.state} data-pos={out ? "out" : pos}>
                <button
                  type="button"
                  className="b-card"
                  data-slot={d.id}
                  data-pos={out ? "out" : pos}
                  data-link={status.state}
                  aria-label={name(d) + " · " + status.text + (focused && !grid ? " · " + t("beacon.open") : "")}
                  aria-pressed={focused}
                  aria-describedby={description}
                  disabled={busy && !options.scanning}
                  tabIndex={focused || grid ? 0 : -1}
                  onClick={(e) => {
                    if (ignore.current && e.detail) {
                      ignore.current = false;
                      return;
                    }
                    if (grid) {
                      select(d.id);
                      expand(false);
                      root.current?.querySelector<HTMLButtonElement>(".b-grid")?.focus();
                    } else if (!focused) select(d.id);
                    else if (!busy) inspect();
                  }}
                >
                  <Hardware kind={kind(d)} online={status.state === "online"} />
                  <span className="b-info">
                    <DeviceStatus status={status} />
                    <b>{label(d)}</b>
                    <span className="b-address">{d.address}</span>
                  </span>
                  {card && (
                    <InspectionReadout
                      id={description}
                      card={card}
                      stopped={options.stopped || status.state === "paused"}
                      offline={status.state === "offline"}
                    />
                  )}
                  <span className="b-serial" aria-hidden="true">
                    {String(i + 1).padStart(2, "0")}
                  </span>
                  {focused && !grid && (
                    <span className="b-enter" aria-label={t("beacon.open")}>
                      <span>{t("beacon.open")}</span> ↗
                    </span>
                  )}
                </button>
                {card && options.cardChecks && (focused || grid) && (
                  <QuickInspection id={d.id} name={name(d)} card={card} checks={options.cardChecks}
                    stopped={options.stopped || status.state === "paused"} />
                )}
              </div>
            );
          })}
        </div>
        {!grid && (
          <nav className="b-pager" aria-label={t("beacon.title")}>
            <button
              type="button"
              className="b-prev"
              disabled={(busy && !options.scanning) || count < 2}
              aria-label={t("beacon.previous")}
              onClick={() => step(-1)}
            >
              ‹
            </button>
            <span aria-live="polite">
              {String(index + 1).padStart(2, "0")} <b>/ {String(count).padStart(2, "0")}</b>
            </span>
            <button
              type="button"
              className="b-next"
              disabled={(busy && !options.scanning) || count < 2}
              aria-label={t("beacon.next")}
              onClick={() => step(1)}
            >
              ›
            </button>
          </nav>
        )}
      </div>
    </section>
  );
}
function minDelay(n: number) {
  return Math.min(n, 6) * 34;
}
