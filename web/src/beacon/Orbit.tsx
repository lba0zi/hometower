import { departures } from "./departure";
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
const duration = 780;
type Drift = { x: number; y: number; pulse: number };
const rest: Drift = { x: 0, y: 0, pulse: 0 };

// Front-loaded quintic easing. The velocity term vanishes at the destination,
// so a second click redirects the moving globe without stopping it for a frame.
export function interpolate(from: Camera, target: Camera, elapsed: number, fixed: boolean, drift = rest) {
  const t = fixed ? 1 : Math.max(0, Math.min(1, elapsed / duration));
  if (t === 1) return { camera: target, pulse: 0, t };
  const tail = (1 - t) ** 4;
  const k = 1 - tail * (1 + 4 * t);
  const carry = duration * t * tail;
  const pulse = drift.pulse * (1 - k) + (1 - drift.pulse) * Math.sin(Math.PI * k);
  const arc = Math.min(32, Math.abs(target.x - from.x) * 0.055);
  const camera = {
    x: mix(from.x, target.x, k) + drift.x * carry,
    y: mix(from.y, target.y, k) + drift.y * carry - arc * Math.sin(Math.PI * k),
    r: mix(from.r, target.r, k) * (1 - 0.045 * Math.sin(Math.PI * k)),
    weights: target.weights.map((v, i) => mix(from.weights[i]!, v, k)),
  };
  return { camera, pulse, t };
}

// Idle means automatic discovery is enabled between probes. Only the
// display clock runs here, independently of the network scheduler.
export function advanceSweep(previous: number, state: string | undefined, dt: number, fixed: boolean) {
  const target = state === "scanning" ? 1 : state === "idle" ? 0.6 : 0;
  if (fixed) return target;
  return previous < target ? Math.min(target, previous + dt * 3) : Math.max(target, previous - dt * 3);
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
    sweep = 0,
    theta = 2.64,
    frame = 0,
    valid = false,
    dirty = true;
  let anchor: HTMLElement | null = null;
  let flights: Animation[] = [];
  const panels = ".orbit-panel,.b-marker,.b-bottom,.cm-rows,.scope-console";
  let drift = rest,
    velocity = rest;
  let timer = 0;
  let lastSwitch = -Infinity;
  const scenery =
    ".b-head,.b-graticule,.b-dial,.overview,.scope-head,.registration,.scope-head ~ *,.orbit-dock";
  const tracks = () => shell.querySelectorAll<HTMLElement>(panels + "," + scenery);
  function abortExit() {
    if (!timer) return;
    window.clearTimeout(timer);
    lastSwitch = performance.now(); // A second click should redirect immediately.
    timer = 0;
    cancel();
  }
  function leave(commit: () => void) {
    const now = performance.now();
    if (!pose || still() || now - lastSwitch < 450 || !canvas.animate || shell.querySelector(".surface")) {
      commit();
      return;
    }
    // Keep the actual panel on screen for the brief exit. No copies of
    // service data, form fields or credentials survive a route change.
    const center = pose;
    const bounds = shell.getBoundingClientRect();
    const items = Array.from(tracks()).filter((e) => !e.parentElement?.closest(scenery));
    const boxes = items.map((e) => e.getBoundingClientRect());
    items.forEach((el, i) => {
      if (el.closest(".security") || el.querySelector(".security")) return;
      const box = boxes[i]!;
      if (!box.width || box.top > innerHeight || box.bottom < 0) return;
      const dx = (bounds.left + center.x - box.left - box.width / 2) * 0.075;
      const dy = (bounds.top + center.y - box.top - Math.min(200, box.height / 2)) * 0.075;
      flights.push(
        el.animate(
          [
            { opacity: 1, translate: "0px 0px", scale: "1" },
            { opacity: 0, translate: dx + "px " + dy + "px", scale: ".94" },
          ],
          { duration: 132, easing: "cubic-bezier(.36,0,.82,.53)", fill: "forwards" },
        ),
      );
    });
    timer = window.setTimeout(() => {
      timer = 0;
      commit();
    }, 132);
  }
  function onFocus(event: FocusEvent) {
    // Moving a card on pointer focus can drop the click between down and up.
    if (event.target instanceof Element && event.target.matches(":focus-visible") && event.target.closest(panels)) cancel();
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
  }
  function open(origin: Camera, layoutOnly: boolean) {
    cancel();
    if (still() || !canvas.animate) return;
    const bounds = shell.getBoundingClientRect();
    const list = Array.from(tracks()).slice(0, 24);
    const rects = list.map((el) => el.getBoundingClientRect());
    list.forEach((el, i) => {
      if (layoutOnly && el.matches(".b-bottom,.b-head")) return;
      const rect = rects[i]!;
      if (!rect.width || rect.top > innerHeight || rect.bottom < 0 || el.querySelector(".security")) return;
      if (el.matches(scenery)) {
        const cable = el.matches(".orbit-dock");
        flights.push(
          el.animate([{ opacity: 0 }, { opacity: 1 }], {
            duration: cable ? 420 : 320,
            delay: cable ? 225 : 0,
            easing: "ease-in-out",
            fill: "backwards",
          }),
        );
        return;
      }
      // One continuous curve. Keep type legible, even on tall scrolling panes.
      const dx = origin.x + bounds.left - rect.left - rect.width * 0.5;
      const dy = origin.y + bounds.top - rect.top - Math.min(rect.height, 360) * 0.5;
      const amount = Math.min(0.38, 168 / Math.max(1, Math.hypot(dx, dy)));
      flights.push(
        el.animate(
          [
            {
              opacity: 0,
              translate: dx * amount + "px " + dy * amount + "px",
              scale: ".86",
              clipPath: "inset(6% 10%)",
            },
            { opacity: 1, translate: "0px 0px", scale: "1", clipPath: "inset(0%)" },
          ],
          {
            duration: 595,
            delay: 62 + Math.min(4, i) * 18,
            easing: "cubic-bezier(.2,.72,.24,1)",
            fill: "backwards",
          },
        ),
      );
    });
  }
  function measure(now: number) {
    const scene = options.tab === "devices" && options.map ? "map" : options.tab === "settings" ? "safety" : options.tab === "tasks" ? "audit" : options.tab;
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
      abortExit();
      from = pose ?? { ...dest, r: dest.r * 0.38 };
      drift = velocity;
      if (active) lastSwitch = performance.now();
      start = now;
      const layoutOnly = (active === "grid" && key === "devices") || (active === "devices" && key === "grid");
      active = key;
      open(dest, layoutOnly);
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
    if (fixed) {
      abortExit();
      cancel();
    }
    const { camera, pulse, t } = interpolate(from, target, now - start, fixed, drift);
    const speed = (value: number) => Math.max(-1.25, Math.min(1.25, value / (dt * 1000)));
    if (t === 1) velocity = rest;
    else if (pose && dt && t > 0)
      velocity = { x: speed(camera.x - pose.x), y: speed(camera.y - pose.y), pulse };
    pose = camera;
    const { x, y, r, weights } = pose;
    const scope = anchor?.closest<HTMLElement>(".scope-head");
    const signal = options.stopped ? undefined : scope?.dataset.state;
    sweep = advanceSweep(sweep, signal, dt, fixed);
    const offset = Number(anchor?.closest<HTMLElement>(".beacon")?.dataset.angle || 0);
    if (!fixed) {
      const rate=shell.parentElement?.dataset.motion==="calm"?0.36:1;
      angle += rate * dt * (0.217 + pulse * 0.78);
      theta += rate * dt * (active === "discovery" ? 2.1 * sweep : 0.625 + pulse * 0.44);
    }
    const size = Math.min(
      1400,
      Math.max(
        320,
        Math.ceil(Math.max(target.r, t < 1 ? from.r : 0) * 4 * Math.min(Math.max(devicePixelRatio || 1, active === "discovery" && !fixed ? 1.75 : 1), 2)),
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
      pulse:shell.parentElement?.dataset.motion==="calm"?0:pulse,
      stopped: options.stopped,
      sweep,
      count: Number(scope?.dataset.count || 0),
      mobile: innerWidth <= 760,
    });
    if (!fixed && (visible || t < 1) && (t < 1 || active !== "discovery" || sweep > 0 || signal === "idle" || signal === "scanning"))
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
  shell.addEventListener("click", abortExit, true);
  departures.set(shell, leave);
  return {
    update(next: Options) {
      options = next;
      wake();
    },
    dispose() {
      cancelAnimationFrame(frame);
      cancel();
      abortExit();
      departures.delete(shell);
      shell.removeEventListener("click", abortExit, true);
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
