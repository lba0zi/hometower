import { meridian } from "../components/BrandMark";

const rad = Math.PI / 180;
export const wrap = (n: number, m: number) => ((n % m) + m) % m;
export const turn = (a: number, b: number) => wrap(b - a + 180, 360) - 180;
export const slots = [315, 45, 90, 135, 225, 270] as const;
// Bearings are controls, not geographic locations. Fold the six terminals
// below the station ID on a phone, in the same clockwise order.
export function position(a: number, w: number, h: number): [number, number] {
  const x = Math.sin(a * rad),
    y = Math.cos(a * rad);
  const narrow = w < 761;
  return [
    w * (0.5 + (narrow ? 0.045 : 0.287) * Math.max(-1, Math.min(1, x * Math.SQRT2))),
    h * ((narrow ? 0.782 : 0.53) - (narrow ? 0.152 : 0.313) * y),
  ];
}
export function nearest(a: number, choices: readonly number[]) {
  let n = 0;
  for (let i = 1; i < choices.length; i++)
    if (Math.abs(turn(a, choices[i]!)) < Math.abs(turn(a, choices[n]!))) n = i;
  return n;
}
export interface Target {
  parked: boolean;
  angle: number;
  motion: boolean;
  stop: boolean;
  scan: boolean;
  drag: number | null;
  pure: boolean;
  spin: number;
}
export function satellite(theta: number) {
  return "translate(" + (155 * Math.cos(theta)).toFixed(2) + " " + (36 * Math.sin(theta)).toFixed(2) + ")";
}

// Animate a single SVG. The face, wordmark and static brand files all
// come from the same drawing. The orange indicator orbits on selection.
export function illuminate(el: HTMLDivElement, readout: HTMLElement, model: Target) {
  const globe = Array.from(el.querySelectorAll<SVGPathElement>(".ht-meridian"));
  const dot = el.querySelector<SVGGElement>(".ht-satellite");
  const calm = matchMedia("(prefers-reduced-motion: reduce), (update: slow)");
  let active = true,
    visible = true,
    frame = 0,
    prev = 0,
    theta = model.angle,
    travel = 0,
    scan = 0,
    delta = 0,
    orientation = model.spin;
  let target = model.angle;
  function wake() {
    if (active && !frame && !model.parked && visible && !document.hidden) frame = requestAnimationFrame(draw);
  }
  function draw(now: number) {
    frame = 0;
    if (!active || !visible || model.parked || document.hidden) return;
    const still = !model.motion || calm.matches || model.stop || navigator.hardwareConcurrency <= 2;
    const dt = Math.min(64, now - prev);
    if (!still && dt < 30) {
      wake();
      return;
    }
    prev = now;
    if (target !== model.angle) {
      target = model.angle;
      delta = still ? 0 : 1;
    }
    if (model.scan && !still && !model.pure) scan = wrap(scan + dt * 0.22, 360);
    else scan = 0;
    const angle = model.drag ?? target + scan;
    theta += turn(theta, angle) * (still || model.drag !== null || model.scan ? 1 : 1 - Math.exp(-dt / 97));
    const reading = String(wrap(Math.round(theta), 360)).padStart(3, "0") + "°";
    if (readout.textContent !== reading) readout.textContent = reading;
    if (still) {
      delta = 0;
      travel = 0;
    } else {
      if (!model.pure) travel = wrap(travel + dt * 0.000116, Math.PI * 2);
      delta = Math.max(0, delta - dt / 1100);
    }
    const phase = model.pure ? model.spin : travel + 0.09 * Math.sin(rad * theta);
    orientation += still
      ? phase - orientation
      : Math.atan2(Math.sin(phase - orientation), Math.cos(phase - orientation)) * (1 - Math.exp(-dt / 59));
    globe.forEach((path, i) => path.setAttribute("d", meridian(i, orientation - 1.48)));
    dot?.setAttribute(
      "transform",
      satellite(
        -0.39 +
          (model.pure ? orientation : Math.cos(theta * rad) * 0.13) -
          delta ** 2 * Math.PI * 2 +
          scan * rad,
      ),
    );
    if (!still && (!model.pure || Math.abs(Math.sin(phase - orientation)) > 0.001 || delta > 0)) wake();
  }
  const io = new IntersectionObserver(([entry]) => {
    visible = !!entry?.isIntersecting;
    wake();
  });
  io.observe(el);
  document.addEventListener("visibilitychange", wake);
  calm.addEventListener("change", wake);
  wake();
  return {
    wake,
    dispose() {
      active = false;
      cancelAnimationFrame(frame);
      io.disconnect();
      document.removeEventListener("visibilitychange", wake);
      calm.removeEventListener("change", wake);
    },
  };
}
