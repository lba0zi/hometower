import { dome, emitter, fallbackSea, mistBank } from "./field";
import { focusY, pointRenderer } from "./prism";
import { startTide } from "./tide";

const pi = Math.PI,
  tau = pi * 2,
  rad = pi / 180;
const { min, max, cos, sin, abs } = Math;
export const wrap = (n: number, m: number) => ((n % m) + m) % m;
export const turn = (a: number, b: number) => wrap(b - a + 180, 360) - 180;
const clamp = (x: number) => max(0, min(1, x));
type C = CanvasRenderingContext2D;
type P = [number, number];
// The six slots are presentation coordinates, never a claim of physical location.
export const slots = [315, 45, 90, 135, 225, 270] as const;
export function position(a: number, w: number, h: number): P {
  const narrow = w < 620;
  const rx = narrow ? 0.372 + 0.232 * cos(rad * a) ** 2 : 0.341,
    ry = narrow ? 0.339 : 0.347;
  return [w * (0.5 + rx * sin(rad * a)), h * (0.526 - ry * cos(rad * a))];
}
// The emitter is fixed to the water. Only the lighthouse, its lens and
// the outgoing beam follow the small vertical movement of the projection.
export function stage(w: number, h: number, time: number, pure: boolean) {
  const narrow = w < 620;
  const height = pure
    ? min(h * (narrow ? 0.866 : 0.971), w * 1.89)
    : min(h * (narrow ? 0.85 : 0.949), w * (narrow ? 1.22 : 1.08));
  const margin = narrow ? 0.224 : w <= 900 ? 0.154 : 0.21;
  const span = pure ? 1.29 : min(1.33, Math.floor((50 * margin * w) / (height * 0.171)) / 50);
  const center = pure ? (narrow ? 0.521 : 0.492) : narrow ? 0.516 : 0.475;
  const drift = pure ? 0 : height * (0.0075 * sin(time * 1.22) + 0.0018 * sin(time * 2.44));
  const top = h * center - height * 0.5 + drift;
  return { height, span, top, lamp: top + focusY * 0.001 * height, base: h * center + height * 0.503 };
}
export function nearest(a: number, choices: readonly number[]) {
  let n = 0;
  for (let i = 1; i < choices.length; i++) if (abs(turn(a, choices[i]!)) < abs(turn(a, choices[n]!))) n = i;
  return n;
}
export interface Target {
  parked: boolean;
  pure: boolean;
  spin: number;
  angle: number;
  day: boolean;
  motion: boolean;
  stop: boolean;
  scan: boolean;
  drag: number | null;
}
const mist = (day: boolean, a: number) => "rgba(" + (day ? "7,73,152" : "85,226,255") + "," + a + ")";
function flare(c: C, x: number, y: number, r: number, col: string) {
  const g = c.createRadialGradient(x, y, 0, x, y, r);
  g.addColorStop(0, col);
  g.addColorStop(1, "transparent");
  c.fillStyle = g;
  c.fillRect(x - r, y - r, r * 2, r * 2);
}
function line(c: C, x: number, y: number, u: number, v: number, col: string | CanvasGradient, width = 1) {
  c.beginPath();
  c.moveTo(x, y);
  c.lineTo(u, v);
  c.strokeStyle = col;
  c.lineWidth = width;
  c.stroke();
}
function ring(c: C, x: number, y: number, r: number, col: string, width: number, a = 0, b = tau, s = 0.218) {
  c.beginPath();
  c.ellipse(x, y, r, r * s, 0, a, b);
  c.strokeStyle = col;
  c.lineWidth = width;
  c.stroke();
}
// The pulse first rises along the filaments, then traverses the bearing.
export function signal(progress: number) {
  const rise = clamp(progress / 0.66);
  const charge = max(0, 1 - abs(progress - 0.62) / 0.17);
  const flight = clamp((progress - 0.62) / 0.38);
  return { rise, charge, flight };
}

function shaft(
  c: C,
  x: number,
  y: number,
  dx: number,
  dy: number,
  time: number,
  day: boolean,
  flight: number,
) {
  const len = Math.hypot(dx, dy);
  if (len < 3) return;
  c.save();
  c.translate(x, y);
  c.rotate(Math.atan2(dy, dx));
  if (!day) c.globalCompositeOperation = "lighter";
  // A stream of discrete pulses joins the focal point to the active device.
  const wide = min(len * 0.075, 42);
  const count = Math.ceil(len / 2.8);
  for (let j = -5; j <= 5; j++) {
    const a = abs(j) / 5;
    c.fillStyle = mist(day, j === 0 ? 0.84 : 0.39 * (1 - 0.64 * a));
    for (let i = 0; i < count; i++) {
      const f = (i / count + time * 0.26 + 0.51 * j + 3) % 1;
      const size = j === 0 ? 1.84 : 1.14;
      c.fillRect(len * f, wide * f * (1 - f * 0.62) * j * 0.2, size, size);
    }
  }
  if (flight > 0 && flight < 1) {
    const pulse = sin(flight * pi);
    const u = flight * len;
    ctxPulse(c, u, 0, 19 + 14 * pulse, day, pulse);
    for (let j = 0; j < 20; j++) {
      const a = j / 20;
      c.fillStyle = mist(day, (1 - a) * pulse);
      c.fillRect(max(0, u - j * 3.3), sin(j * 6.7) * a * 5, 2, 2);
    }
  }
  const u = ((time * 0.75) % 1) * len;
  line(c, max(0, u - 13), 0, u, 0, mist(day, 0.87), 1.4);
  flare(c, len, 0, 34, mist(day, 0.42));
  c.restore();
}
function ctxPulse(c: C, x: number, y: number, size: number, day: boolean, energy: number) {
  c.save();
  c.translate(x, y);
  c.scale(1, 0.18);
  flare(c, 0, 0, size, mist(day, energy * 0.58));
  c.scale(1, 0.18);
  flare(c, 0, 0, size, mist(day, energy));
  c.restore();
}

export function illuminate(
  el: HTMLDivElement,
  canvas: HTMLCanvasElement,
  water: HTMLCanvasElement,
  readout: HTMLElement,
  model: Target,
) {
  const c = canvas.getContext("2d");
  if (!c) return;
  const drawPoints = pointRenderer();
  const sky = document.createElement("canvas"),
    sc = sky.getContext("2d")!;
  const calm = matchMedia("(prefers-reduced-motion: reduce), (update: slow)");
  let tide: ReturnType<typeof startTide>,
    lost = false;
  function init() {
    try {
      tide = startTide(water);
    } catch {
      tide = undefined;
    }
    water.hidden = !tide;
  }
  init();
  function lose(e: Event) {
    e.preventDefault();
    lost = true;
    water.hidden = true;
    tide = undefined;
    wake();
  }
  function restore() {
    lost = false;
    init();
    wake();
  }
  water.addEventListener("webglcontextlost", lose);
  water.addEventListener("webglcontextrestored", restore);
  let active = true,
    frame = 0,
    angle = model.angle,
    velocity = 0,
    prev = 0,
    start = 0,
    w = 0,
    h = 0,
    dpr = 1,
    vis = true,
    skykey = "",
    seaTime = -1,
    scanStart = 0,
    pulseStart = -2000,
    inspection = false,
    spin = model.spin,
    previousAngle = model.angle;
  let zoom: Animation | undefined;
  // Maintain dot spacing under load. Reduce sea refresh rate before pixel density.
  let seaPixels = 2200000,
    interval = 0.031,
    late = 0;
  function scaleSea() {
    const k = min(dpr, Math.sqrt(seaPixels / max(1, w * h)));
    water.width = Math.round(w * k);
    water.height = Math.round(h * k);
    seaTime = -1;
  }
  function size() {
    w = el.clientWidth;
    h = el.clientHeight;
    dpr = min(devicePixelRatio, 1.7, Math.sqrt(3500000 / max(1, w * h)));
    canvas.width = sky.width = Math.round(w * dpr);
    canvas.height = sky.height = Math.round(h * dpr);
    scaleSea();
    skykey = "";
    wake();
  }
  function wake() {
    if (!frame && active && !model.parked && vis && !document.hidden && w && h)
      frame = requestAnimationFrame(paint);
  }
  function paint(now: number) {
    frame = 0;
    if (!active || !vis || model.parked || document.hidden || w <= 0 || h <= 0) return;
    const ctx = c!;
    const day = model.day,
      still = calm.matches || !model.motion || navigator.hardwareConcurrency <= 2;
    const fresh = skykey !== String(day) + model.stop;
    if (!start) start = now;
    const boot = still || model.stop || model.pure ? 1 : clamp((now - start) / 1300);
    const t = still || model.stop ? 0 : now / 1000;
    if (previousAngle !== model.angle) {
      previousAngle = model.angle;
      if (!still && !model.stop && !model.pure) pulseStart = now;
    }
    const scan = !model.pure && model.scan && !model.stop && !still && model.drag === null;
    if (!scan) scanStart = 0;
    else if (!scanStart) scanStart = now;
    const p = scan ? ((now - scanStart) / 1540) % 1 : 0;
    const follow =
      model.drag !== null ||
      scan ||
      abs(turn(angle, model.angle)) > 0.002 ||
      abs(velocity) > 0.03 ||
      boot < 1;
    if (!still && !fresh && !follow && now - prev < 15) {
      wake();
      return;
    }
    if (!model.pure && !still && tide && prev && now - prev < 220) {
      late = max(0, late + (now - prev > 32 ? 2 : -0.35));
      if (late >= 8 && seaPixels > 870000) {
        seaPixels = Math.max(870000, seaPixels * 0.66);
        interval = seaPixels < 1050000 ? 0.062 : 0.043;
        scaleSea();
        late = 0;
      }
    }
    let dt = min(0.054, (now - prev) * 0.001);
    prev = now;
    if (inspection !== model.pure || still || model.stop) {
      zoom?.cancel();
      inspection = model.pure;
      if (inspection && !still && !model.stop) {
        spin = model.spin - 0.94;
        zoom = canvas.animate?.([{ transform: "translateY(-8%) scale(.76)" }, { transform: "none" }], {
          duration: 490,
          easing: "cubic-bezier(.18,.78,.22,1)",
        });
      }
    }
    if (inspection) {
      const rate = zoom?.playState === "running" ? 9 : 31;
      spin = still || model.stop ? model.spin : spin + (model.spin - spin) * (1 - Math.exp(-dt * rate));
    }
    if (still || model.stop || model.drag !== null || scan) {
      velocity = 0;
      angle = model.drag ?? model.angle + p * 360;
    } else {
      while (dt > 0) {
        const step = min(1 / 125, dt);
        dt -= step;
        velocity += (turn(angle, model.angle) * 146 - velocity * 18.7) * step;
        angle += velocity * step;
      }
    }
    if (fresh) {
      skykey = String(day) + model.stop;
      sc.setTransform(dpr, 0, 0, dpr, 0, 0);
      sc.clearRect(0, 0, w, h);
      dome(sc, w, h, day);
    }
    const center = w / 2;
    const { height, span, top, lamp, base } = stage(w, h, t, model.pure);
    const facing = angle - (1 - boot) ** 2 * 125;
    const [tx, ty] = position(facing, w, h);
    const clean = String(wrap(Math.round(facing), 360)).padStart(3, "0") + "°";
    if (readout.textContent !== clean) readout.textContent = clean;
    if (!model.pure && tide && !lost && (fresh || still || t - seaTime > interval || t < seaTime)) {
      tide.draw(t, day, 0.54, base / h, height / h, model.stop ? -8 : (tx - center) / h, w, h);
      seaTime = t;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const enabled = !model.stop;
    const { rise, charge, flight } = signal(
      enabled && !still && !model.pure ? clamp((now - pulseStart) / 1270) : 1,
    );
    const rest = -0.115 + 0.21 * sin(0.37 * t);
    const yaw = model.pure ? spin : rest + sin(facing * rad) * 0.175;
    if (!model.pure) {
      ctx.drawImage(sky, 0, 0, w, h);
      if (!tide || lost) fallbackSea(ctx, w, h, t, day);
      mistBank(ctx, w, h, t, day);
      // Reserve dark water right behind the lattice. No silhouette mask.
      ctx.save();
      ctx.translate(center, top + 0.53 * height);
      ctx.scale(0.53, 1);
      flare(ctx, 0, 0, height * 0.74, day ? "#f4fbffed" : "#01041afc");
      ctx.restore();
      if (enabled) {
        ctx.save();
        if (!day) ctx.globalCompositeOperation = "lighter";
        const power = still ? 0.7 : 0.71 + 0.07 * cos(t * 2);
        emitter(ctx, center, base, height, top + height * (0.89 + 0.031 * span), t, p, day);
        if (boot > 0.68) {
          ctx.globalAlpha = clamp((boot - 0.68) * 3.125);
          shaft(ctx, center, lamp, tx - center, ty - lamp, t, day, flight);
          ctxPulse(ctx, center, lamp, height * (0.202 + 0.1 * charge), day, 0.48 + charge * 0.48);
          flare(ctx, center, lamp, height * 0.157, mist(day, 0.23 * power + 0.22 * charge));
          flare(ctx, center, lamp, height * 0.044, mist(day, 0.46 * power));
          const ret = (t * 0.88) % 1;
          ring(ctx, tx, ty, 9 + ret * 22, mist(day, 0.94 * (1 - ret)), 1.2, 0, tau, 1);
        }
        ctx.restore();
      }
    }
    drawPoints(ctx, center, top, height, span, dpr, day, {
      time: t,
      yaw,
      boot,
      pulse: rise,
      pure: model.pure,
      live: enabled,
    });
    if (!still && !model.stop) wake();
  }
  const ro = new ResizeObserver(size);
  ro.observe(el);
  const io = new IntersectionObserver(([e]) => {
    vis = !!e?.isIntersecting;
    wake();
  });
  io.observe(el);
  document.addEventListener("visibilitychange", wake);
  calm.addEventListener("change", wake);
  size();
  return {
    wake,
    dispose() {
      active = false;
      zoom?.cancel();
      cancelAnimationFrame(frame);
      io.disconnect();
      ro.disconnect();
      document.removeEventListener("visibilitychange", wake);
      calm.removeEventListener("change", wake);
      water.removeEventListener("webglcontextlost", lose);
      water.removeEventListener("webglcontextrestored", restore);
      tide?.dispose();
    },
  };
}
