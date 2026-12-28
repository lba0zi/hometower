import { meridian } from "../components/BrandMark";
import { satellite, SIGNAL_HOME, tail, turn, wrap } from "./optics";

export interface View {
  selected: string;
  bearing: number;
  aimed: number | null;
  spin: number;
  pure: boolean;
  grid: boolean;
  motion: boolean;
  stopped: boolean;
  scanning: boolean;
}

const tau = Math.PI * 2;
const degrees = 360 / tau;
const ease = (p: number) => p * p * (3 - 2 * p);

// Keep motion local to the live console. No per-frame React render, filter
// regeneration or animation in the exported SVGs.
export function connectTransmission(root: HTMLElement) {
  const meridians = Array.from(root.querySelectorAll<SVGPathElement>(".ht-meridian"));
  const dot = root.querySelector<SVGGElement>(".ht-satellite")!;
  const trails = Array.from(root.querySelectorAll<SVGPathElement>(".ht-trail path"));
  const masters = trails.map((path) => path.getAttribute("d")!);
  const sheen = root.querySelector<SVGLinearGradientElement>(".ht-sheen")!;
  const dial = root.querySelector("output")!;
  const doc = root.ownerDocument;
  const win = doc.defaultView!;
  const calm = win.matchMedia("(prefers-reduced-motion: reduce), (update: slow)");
  let view: View | undefined;
  let frame = 0,
    visible = true,
    closed = false;
  let last: number | null = null;
  let time = 0,
    world = 0,
    angle = 0,
    scan = 0;
  let holdUntil = 0,
    shineStart = 460;
  let orbit = SIGNAL_HOME,
    from = SIGNAL_HOME,
    distance = tau,
    flightStart = 520,
    duration = 1820;
  let nextPass = flightStart + duration + 8200;

  function launch(ms: number) {
    from = orbit;
    // Continue in the same direction if another device is selected mid-lap.
    distance = wrap(from - SIGNAL_HOME, tau);
    if (distance < Math.PI * 0.75) distance += tau;
    flightStart = time;
    duration = (ms * distance) / tau;
    nextPass = flightStart + duration + 8200;
    shineStart = time;
  }
  function read(bearing: number) {
    const label = String(wrap(Math.round(bearing), 360)).padStart(3, "0") + "°";
    if (dial.textContent !== label) dial.textContent = label;
  }
  function draw(phase: number, signal: number, shine: number, still = false) {
    if (root.closest("[data-orbit]")) return;
    meridians.forEach((path, i) => path.setAttribute("d", meridian(i, -1.48 + phase)));
    dot.setAttribute("transform", satellite(signal));
    trails.forEach((path, i) => path.setAttribute("d", still ? masters[i]! : tail(signal, i === 1)));
    const x = shine > 0 && shine < 1 ? -130 + 990 * ease(shine) : -130;
    const matrix = "translate(" + x.toFixed(1) + " 0) skewX(-23)";
    if (sheen.getAttribute("gradientTransform") !== matrix) sheen.setAttribute("gradientTransform", matrix);
  }
  function paused() {
    return closed || !view || view.grid || !visible || doc.hidden;
  }
  function still() {
    return !view?.motion || view.stopped || calm.matches || win.navigator.hardwareConcurrency <= 2;
  }
  function schedule() {
    if (paused() || still()) {
      win.cancelAnimationFrame(frame);
      frame = 0;
      last = null;
      if (view && !closed && !view.grid && still()) {
        angle = view.aimed ?? view.bearing;
        read(angle);
        draw(view.pure ? view.spin : 0, SIGNAL_HOME, 0, true);
      }
    } else if (!frame) frame = win.requestAnimationFrame(tick);
  }
  function tick(now: number) {
    frame = 0;
    if (!view || paused() || still()) {
      schedule();
      return;
    }
    const dt = last === null ? 0 : Math.min(80, now - last);
    if (last !== null && dt < 15) {
      schedule();
      return;
    }
    last = now;
    time += dt;
    const sweep = view.scanning && !view.pure;
    scan = sweep ? wrap(scan + dt * 0.24, 360) : 0;
    const target = view.aimed ?? view.bearing + scan;
    angle += turn(angle, target) * (sweep || view.aimed !== null ? 1 : 1 - Math.exp(-dt / 90));
    read(angle);
    const manual = view.pure && time < holdUntil;
    if (!manual) world = wrap(world + dt * (sweep ? 0.00053 : 0.00013), tau);
    if (sweep) {
      orbit -= (dt * tau) / 1500;
    } else {
      if (time > nextPass) launch(view.pure ? 2900 : 2150);
      const p = Math.max(0, Math.min(1, (time - flightStart) / duration));
      orbit = from - distance * ease(p);
      if (p === 1) orbit = SIGNAL_HOME + 0.085 * Math.sin((time - flightStart - duration) / 1300);
    }
    draw(
      world + (view.pure ? view.spin : 0.1 * Math.sin(angle / degrees)),
      orbit,
      (time - shineStart) / 1100,
    );
    schedule();
  }
  function update(next: View) {
    const prev = view;
    view = next;
    if (!prev) angle = next.bearing;
    if (prev && next.pure && next.spin !== prev.spin) holdUntil = time + 1450;
    if (
      prev &&
      !still() &&
      (prev.selected !== next.selected ||
        prev.pure !== next.pure ||
        (prev.scanning && !next.scanning) ||
        prev.stopped ||
        !prev.motion)
    ) {
      launch(next.pure ? 2200 : 1450);
    }
    if (prev && !prev.scanning && next.scanning) shineStart = time;
    schedule();
  }
  const observer = new win.IntersectionObserver(([entry]) => {
    visible = !!entry?.isIntersecting;
    schedule();
  });
  observer.observe(root);
  doc.addEventListener("visibilitychange", schedule);
  calm.addEventListener("change", schedule);
  return {
    update,
    dispose() {
      closed = true;
      win.cancelAnimationFrame(frame);
      observer.disconnect();
      doc.removeEventListener("visibilitychange", schedule);
      calm.removeEventListener("change", schedule);
    },
  };
}
