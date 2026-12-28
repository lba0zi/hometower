import { useLayoutEffect, useRef, type ReactNode } from "react";
import type { Tab } from "../components/Workspace";
import { projection } from "./sphere.mjs";
import "./orbit.css";

export function Projection({ scene, children }: { scene: Tab; children: ReactNode }) {
  return (
    <div className="projection" data-scene={scene}>
      <div className="orbit-dock" aria-hidden="true">
        <i />
        <i />
        <i />
      </div>
      <div className="orbit-panel">{children}</div>
    </div>
  );
}

type Options = { tab: Tab; map: boolean; grid: boolean; day: boolean; motion: boolean; stopped: boolean };
const scenes = ["devices", "map", "discovery", "vault", "approvals", "audit", "safety"];
const mix = (a: number, b: number, p: number) => a + (b - a) * p;
type Camera = { x: number; y: number; r: number; weights: number[] };
// On interruption the last displayed camera becomes the next origin.
export function interpolate(from: Camera, target: Camera, elapsed: number, fixed: boolean) {
  const t = fixed ? 1 : Math.max(0, Math.min(1, elapsed / 1010));
  const k = t * t * (3 - 2 * t);
  const pulse = t === 1 ? 0 : Math.sin(Math.PI * k);
  const camera = {
    x: mix(from.x, target.x, k),
    y: mix(from.y, target.y, k),
    r: mix(from.r, target.r, k) * (1 - 0.12 * pulse),
    weights: target.weights.map((v, i) => mix(from.weights[i]!, v, k)),
  };
  return { camera, pulse, t };
}

function controller(canvas: HTMLCanvasElement) {
  const shell = canvas.parentElement!;
  if (typeof Path2D === "undefined" || typeof ResizeObserver === "undefined") return;
  const g = canvas.getContext("2d");
  if (!g) return;
  const draw = projection(g);
  const reduce = matchMedia("(prefers-reduced-motion: reduce), (update: slow)");
  let options: Options,
    active = "",
    target: Camera | undefined,
    from: Camera | undefined,
    pose: Camera | undefined;
  let last = 0,
    start = 0,
    angle = 0.31,
    theta = 2.64,
    frame = 0,
    valid = false,
    dirty = true;
  let anchor: HTMLElement | null = null;
  let flights: Animation[] = [];
  const panels = ".orbit-panel,.b-marker,.b-bottom,.cm-rows,.scope-console";
  let outgoing: { x: number; y: number; w: number; h: number }[] = [];
  // Keep only panel bounds across navigation. No bitmap or copy of sensitive content.
  const trails = document.createElement("div");
  trails.className = "orbit-trails";
  trails.setAttribute("aria-hidden", "true");
  canvas.after(trails);
  function retract(center: Camera, previous: typeof outgoing) {
    for (const { x, y, w, h } of previous) {
      const strip = document.createElement("i");
      strip.style.cssText = "left:" + x + "px;top:" + y + "px;width:" + w + "px;height:" + h + "px";
      trails.append(strip);
      const flight = strip.animate(
        [
          { opacity: 0.76, transform: "none" },
          {
            opacity: 0,
            transform:
              "translate(" + (center.x - x - w / 2) + "px," + (center.y - y - h / 2) + "px) scale(.04,.015)",
          },
        ],
        { duration: 405, easing: "cubic-bezier(.5,.05,.25,1)" },
      );
      flight.onfinish = () => strip.remove();
      flights.push(flight);
    }
  }
  function onFocus(event: FocusEvent) {
    if (event.target instanceof Element && event.target.closest(panels)) cancel();
  }

  const still = () =>
    options.stopped || !options.motion || reduce.matches || navigator.hardwareConcurrency <= 2;
  function wake() {
    dirty = true;
    if (!document.hidden && !frame) frame = requestAnimationFrame(paint);
  }
  let visible = true;
  const monitor =
    typeof IntersectionObserver === "undefined"
      ? null
      : new IntersectionObserver(([entry]) => {
          if (entry) {
            visible = entry.isIntersecting;
            if (visible) wake();
          }
        });
  monitor?.observe(canvas);
  const resized = new ResizeObserver(wake);
  const observer = new MutationObserver(wake);
  function cancel() {
    flights.forEach((a) => a.cancel());
    flights = [];
    trails.replaceChildren();
  }
  function open(scene: string, origin: Camera, previous: typeof outgoing) {
    cancel();
    if (still() || typeof canvas.animate !== "function") return;
    if (pose) retract(pose, previous);
    const list = shell.querySelectorAll<HTMLElement>(panels);
    const bounds = shell.getBoundingClientRect();
    list.forEach((el, i) => {
      if (!el.animate || i > 12 || el.closest('.projection[data-scene="safety"]')) return;
      const rect = el.getBoundingClientRect();
      if (!rect.width || rect.top > innerHeight) return;
      const dx = origin.x + bounds.left - rect.left - rect.width * 0.5;
      const dy = origin.y + bounds.top - rect.top - Math.min(rect.height, 440) * 0.5;
      flights.push(
        el.animate(
          [
            { opacity: 0, translate: dx + "px " + dy + "px", scale: ".06 .02", clipPath: "inset(44% 44%)" },
            {
              opacity: 0.7,
              translate: dx * 0.24 + "px " + dy * 0.24 + "px",
              scale: ".73 .68",
              clipPath: "inset(10% 7%)",
              offset: 0.48,
            },
            { opacity: 1, translate: "0px 0px", scale: "1 1", clipPath: "inset(0%)" },
          ],
          {
            duration: 620,
            delay: (scene === "devices" ? 155 : 210) + Math.min(5, i) * 32,
            easing: "cubic-bezier(.25,.65,.23,1)",
            fill: "backwards",
          },
        ),
      );
    });
  }
  function measure(now: number) {
    const scene = options.tab === "devices" && options.map ? "map" : options.tab;
    const next = shell.querySelector<HTMLElement>(
      ".orbit-dock,.cm-sphere,.scope-display,.orbit-mini,.beacon[data-grid=false] .b-transmission,.first-use .ht-station",
    );
    if (next !== anchor) {
      resized.disconnect();
      resized.observe(shell);
      if (next) resized.observe(next);
      anchor = next;
    }
    if (!next) {
      canvas.hidden = true;
      valid = false;
      return;
    }
    const box = next.getBoundingClientRect(),
      base = shell.getBoundingClientRect();
    const mini = options.grid && next.classList.contains("orbit-mini");
    const home = scene === "devices" && !mini;
    const key = mini ? "grid" : scene;
    const w = box.width,
      h = box.height;
    if (!w || !h) {
      canvas.hidden = true;
      valid = false;
      return;
    }
    valid = true;
    const r = home
      ? Math.min(w * 0.244, h * 0.338)
      : scene === "discovery"
        ? Math.min(w * 0.34, h * 0.357)
        : Math.min(w / (scene === "audit" ? 4 : 3.27), h * 0.34);
    const dest = {
      x: box.left - base.left + w / 2,
      y: box.top - base.top + h * (home ? 0.35 : 0.5),
      r,
      weights: scenes.map((s) => Number(s === scene && !mini)),
    };
    if (key !== active) {
      from = pose ?? { ...dest, r: dest.r * 0.13 };
      start = now;

      active = key;
    }
    const previous = outgoing;
    if (!flights.some((a) => a.playState === "running") || key !== shell.dataset.orbit) {
      outgoing = Array.from(shell.querySelectorAll(panels))
        .slice(0, 10)
        .map((panel) => {
          const rect = panel.getBoundingClientRect();
          return {
            x: rect.left - base.left,
            y: rect.top - base.top,
            w: rect.width,
            h: Math.min(rect.height, 460),
          };
        })
        .filter((rect) => rect.w > 0 && rect.h > 0 && rect.y < innerHeight);
    }
    if (key !== shell.dataset.orbit) {
      open(scene, dest, previous);
    }
    target = dest;
    canvas.hidden = false;
    shell.dataset.orbit = key;
  }
  function paint(now: number) {
    frame = 0;
    if (document.hidden) return;
    const dt = last ? Math.min(0.066, (now - last) / 1000) : 0;
    last = now;
    if (dirty) {
      measure(now);
      dirty = false;
    }
    if (!valid || !target || !from) return;
    const fixed = still();
    if (fixed) cancel();
    const { camera, pulse, t } = interpolate(from, target, now - start, fixed);
    pose = camera;
    const { x, y, r, weights } = pose;
    const scope = anchor?.closest<HTMLElement>(".scope-head");
    const scanning = scope?.dataset.state === "scanning";
    const offset = Number(anchor?.closest<HTMLElement>(".beacon")?.dataset.angle || 0);
    if (!fixed) {
      angle += dt * (0.217 + pulse * 2);
      theta += dt * (scanning ? 2.5 : active === "discovery" ? 0 : 0.625 + pulse * 0.66);
    }
    const size = Math.min(
      1400,
      Math.max(
        320,
        Math.ceil(Math.max(target.r, t < 1 ? from.r : 0) * 4 * Math.min(devicePixelRatio || 1, 2)),
      ),
    );
    if (canvas.width !== size) canvas.width = canvas.height = size;
    canvas.style.transform =
      "translate3d(" + (x - 2 * r) + "px," + (y - 2 * r) + "px,0) scale(" + r / 100 + ")";
    draw({
      theta,
      spin: angle + offset,
      weights,
      day: options.day,
      pulse,
      stopped: options.stopped,
      scanning,
      count: Number(scope?.dataset.count || 0),
      mobile: innerWidth <= 760,
    });
    if (!fixed && (visible || t < 1) && (t < 1 || active !== "discovery" || scanning))
      frame = requestAnimationFrame(paint);
  }
  // Only visual state feeds the renderer. It cannot trigger a scan or inspection.
  observer.observe(shell, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["data-angle", "data-state", "data-count", "data-pure", "data-grid", "open"],
  });
  reduce.addEventListener("change", wake);
  document.addEventListener("visibilitychange", wake);
  window.addEventListener("resize", wake);
  shell.addEventListener("focusin", onFocus);
  return {
    update(next: Options) {
      options = next;
      wake();
    },
    dispose() {
      cancelAnimationFrame(frame);
      cancel();
      trails.remove();
      observer.disconnect();
      resized.disconnect();
      monitor?.disconnect();
      reduce.removeEventListener("change", wake);
      document.removeEventListener("visibilitychange", wake);
      window.removeEventListener("resize", wake);
      shell.removeEventListener("focusin", onFocus);
      delete shell.dataset.orbit;
    },
  };
}
export function Orbit(props: Options) {
  const ref = useRef<HTMLCanvasElement>(null);
  const engine = useRef<ReturnType<typeof controller>>(undefined);
  useLayoutEffect(() => {
    engine.current = controller(ref.current!);
    return () => engine.current?.dispose();
  }, []);
  useLayoutEffect(() => {
    engine.current?.update(props);
  });
  return <canvas ref={ref} className="orbit" aria-hidden="true" />;
}
