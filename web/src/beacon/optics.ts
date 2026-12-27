import { prism } from "./prism";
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
  const rx = narrow ? 0.372 : 0.341,
    ry = narrow ? 0.339 : 0.347;
  return [w * (0.5 + rx * sin(rad * a)), h * (0.526 - ry * cos(rad * a))];
}
export function nearest(a: number, choices: readonly number[]) {
  let n = 0;
  for (let i = 1; i < choices.length; i++) if (abs(turn(a, choices[i]!)) < abs(turn(a, choices[n]!))) n = i;
  return n;
}
export interface Target {
  parked: boolean;
  angle: number;
  day: boolean;
  motion: boolean;
  stop: boolean;
  scan: boolean;
  drag: number | null;
}
const mist = (day: boolean, a: number) => "rgba(" + (day ? "7,73,152" : "85,226,255") + "," + a + ")";
const violet = (day: boolean, a: number) => "rgba(" + (day ? "85,47,159" : "212,106,255") + "," + a + ")";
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
function projector(
  c: C,
  x: number,
  y: number,
  r: number,
  t: number,
  day: boolean,
  front: boolean,
  scan: number,
) {
  const a = front ? 0 : pi;
  c.save();
  if (!day) c.globalCompositeOperation = "lighter";
  for (const [scale, opacity, size] of [
    [1, 0.68, 1.2],
    [1.02, 0.26, 0.85],
    [1.17, 0.18, 1],
    [0.94, 0.24, 2],
    [0.76, 0.68, 0.8],
    [0.6, 0.36, 0.7],
  ] as const)
    ring(c, x, y, r * scale, mist(day, opacity), size, a, a + pi);
  for (let j = 0; j < 120; j++) {
    const u = a + (j * pi) / 120,
      d = j % 10 === 0 ? 1.085 : j % 5 === 0 ? 1.065 : 1.045;
    line(
      c,
      x + cos(u) * r * 1.024,
      y + sin(u) * r * 0.223,
      x + cos(u) * r * d,
      y + sin(u) * r * d * 0.218,
      mist(day, j % 5 === 0 ? 0.69 : 0.32),
      j % 10 === 0 ? 1.65 : 0.85,
    );
  }
  c.beginPath();
  c.rect(x - 2 * r, front ? y : y - r, 4 * r, r);
  c.clip();
  for (let i = 0; i < 6; i++) {
    const a = i * 0.997 + t * (i % 2 ? 0.19 : -0.22);
    ring(
      c,
      x,
      y,
      r * (0.83 + 0.046 * (i % 3)),
      i % 2 ? mist(day, 0.95) : violet(day, 0.92),
      i % 2 ? 2.4 : 1.5,
      a,
      a + 0.13 + 0.055 * i,
    );
  }
  const p = scan > 0 ? scan : (t * 0.39) % 1;
  ring(c, x, y, r * (0.56 + p * 1.09), mist(day, (1 - p) * (scan ? 0.94 : 0.53)), 1.26);
  c.restore();
}
function shaft(c: C, x: number, y: number, dx: number, dy: number, time: number, day: boolean) {
  const len = Math.hypot(dx, dy);
  if (len < 3) return;
  c.save();
  c.translate(x, y);
  c.rotate(Math.atan2(dy, dx));
  if (!day) c.globalCompositeOperation = "lighter";
  const wide = min(len * 0.137, 70),
    end = len * 1.085;
  for (let i = 0; i < 12; i++) {
    const a = i / 11,
      b = wide * (0.08 + a * 0.93);
    const g = c.createLinearGradient(0, 0, end, 0);
    g.addColorStop(0, mist(day, 0.105));
    g.addColorStop(0.54, mist(day, 0.044));
    g.addColorStop(0.89, mist(day, 0.029));
    g.addColorStop(1, mist(day, 0));
    c.fillStyle = g;
    c.beginPath();
    c.moveTo(0, -2);
    c.lineTo(end, -b);
    c.lineTo(end, b);
    c.lineTo(0, 2);
    c.fill();
  }
  for (let i = 0; i < 28; i++) {
    const f = (i / 28 + time * 0.26) % 1,
      y0 = sin(i * 131.6) * f * wide * 0.54;
    line(c, len * f, y0, len * f + min(38, len * 0.073), y0 * 1.08, mist(day, 0.14), 0.69);
  }
  line(c, 0, 0, len, 0, mist(day, 0.65), 1);
  const u = ((time * 0.75) % 1) * len,
    g = c.createLinearGradient(u - 50, 0, u + 1, 0);
  g.addColorStop(0, mist(day, 0));
  g.addColorStop(1, day ? "#1638cf" : "#eaffff");
  line(c, max(0, u - 50), 0, u, 0, g, 1.65);
  flare(c, len, 0, 34, mist(day, 0.42));
  c.restore();
}
function skyline(c: C, w: number, h: number, day: boolean) {
  let seed = 873;
  const noise = () => {
    seed = (seed * 16807) % 2147483647;
    return seed / 2147483647;
  };
  for (let i = 0; i < 440; i++) {
    const x = noise() * w,
      y = noise() * h * 0.51;
    c.fillStyle = mist(day, noise() * 0.54);
    c.fillRect(x, y, noise() * 1.4 + 0.4, 1.28);
  }
  for (let x = 0; x < w; x += 64)
    for (let y = 28; y < h * 0.86; y += 62) {
      const a = mist(day, 0.126);
      line(c, x - 2.5, y, x + 2.5, y, a);
      line(c, x, y - 2.5, x, y + 2.5, a);
    }
  // Distant relay towers disappear into the sea mist toward the optical axis.
  for (let i = 0; i < 190; i++) {
    const x = noise() * w,
      edge = (abs(x / w - 0.5) - 0.215) * 3.55;
    if (edge <= 0) continue;
    const y0 = h * 0.54,
      bw = 1 + noise() * w * 0.014,
      bh = (0.021 + noise() ** 3 * 0.136) * edge * h;
    const y = y0 - bh;
    c.fillStyle = day ? "#3a567f26" : "#0b1a4670";
    c.fillRect(x, y, bw, bh);
    if (i % 3 === 0) {
      const ink = x < w / 2 ? mist(day, 0.52) : violet(day, 0.61);
      line(c, x, y, x + bw, y, ink, 0.86);
      line(c, x + bw * 0.5, y, x + bw * 0.5, y - bh * 0.26, ink, 0.62);
      c.fillStyle = ink;
      c.fillRect(x + bw * 0.5, y - bh * 0.26, 1.65, 1.65);
      for (let k = 2; k < bh; k += 3.5) if (noise() > 0.37) c.fillRect(x + bw * 0.2, y + k, bw * 0.45, 1);
    }
  }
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
    scanStart = 0;
  // Keep the optical assembly at display resolution. Adapt the more expensive
  // refraction pass independently when the compositor falls behind.
  let seaPixels = 620000,
    interval = 0.043,
    late = 0;
  function scaleSea() {
    const k = min(1, Math.sqrt(seaPixels / max(1, w * h)));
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
    const boot = still || model.stop ? 1 : start ? clamp((now - start) / 1090) : 0;
    const t = still || model.stop ? 0 : now / 1000;
    const scan = model.scan && !model.stop && !still && model.drag === null;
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
    if (!still && tide && prev && now - prev < 220) {
      late = max(0, late + (now - prev > 32 ? 2 : -0.35));
      if (late >= 8 && seaPixels > 140000) {
        seaPixels = Math.max(140000, seaPixels * 0.49);
        interval = seaPixels < 180000 ? 0.078 : 0.056;
        scaleSea();
        late = 0;
      }
    }
    let dt = min(0.054, (now - prev) * 0.001);
    prev = now;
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
      skyline(sc, w, h, day);
    }
    const center = w / 2;
    const height = min(h * (w < 620 ? 0.732 : 0.864), w * 1.075);
    const top = h * 0.49 - height * 0.5;
    const base = top + 0.934 * height,
      lamp = top + 0.235 * height,
      radius = min(w * 0.387, height * 0.435);
    const facing = angle - (1 - boot) ** 2 * 125;
    const [tx, ty] = position(facing, w, h);
    const clean = String(wrap(Math.round(facing), 360)).padStart(3, "0") + "°";
    if (readout.textContent !== clean) readout.textContent = clean;
    if (tide && !lost && (fresh || still || t - seaTime > interval || t < seaTime)) {
      tide.draw(t, day, 0.54, base / h, height / h, model.stop ? -8 : (tx - center) / h);
      seaTime = t;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(sky, 0, 0, w, h);
    const enabled = !model.stop;
    if (enabled) {
      // A rotating helical filament makes the projection cylinder readable.
      if (!day) {
        const d = radius * 1.038;
        ctx.save();
        ctx.globalCompositeOperation = "lighter";
        const g = ctx.createLinearGradient(0, base - height * 0.74, 0, base);
        g.addColorStop(0, mist(day, 0));
        g.addColorStop(0.81, mist(day, 0.046));
        g.addColorStop(1, mist(day, 0.16));
        ctx.beginPath();
        ctx.moveTo(center - d, base);
        ctx.lineTo(center - 0.28 * d, base - height * 0.74);
        ctx.lineTo(center + 0.28 * d, base - height * 0.74);
        ctx.lineTo(center + d, base);
        ctx.fillStyle = g;
        ctx.fill();
        for (let i = 0; i < 86; i++) {
          const u = (i * 0.012 + t * 0.1) % 1;
          const a = u * 5.8 + t * 0.44,
            rr = radius * (0.69 - 0.36 * u);
          const x = center + rr * cos(a),
            y = base - u * height * 0.69 + rr * sin(a) * 0.145;
          ctx.fillStyle = mist(false, 0.5 * (1 - u));
          ctx.fillRect(x, y, 1.9, 1.5);
        }
        ctx.restore();
      }
      flare(ctx, center, base, radius * 1.12, mist(day, 0.17));
      projector(ctx, center, base, radius, t, day, false, p);
      for (let j = 0; j < 123; j++) {
        const k = (t * (0.092 + 0.087 * (j % 4)) + j * 0.13) % 1;
        const x = center + radius * (0.38 + (j % 6) * 0.123) * sin(j * 77.27 + 0.09 * t);
        const y = base - k * height * 0.77;
        const a = 0.6 * (1 - k) ** 1.7;
        line(
          ctx,
          x,
          y,
          x,
          y - 1 - (j % 8) * k * 1.7,
          j % 3 ? mist(day, a) : violet(day, a),
          j % 6 ? 0.84 : 1.51,
        );
      }
      for (let j = 0; j < 19; j++) {
        const x = radius * 0.876 * cos(j * 241.5 + t * 0.061);
        const v = ctx.createLinearGradient(0, base, 0, top + 0.17 * height);
        v.addColorStop(0, mist(day, 0.21));
        v.addColorStop(1, mist(day, 0));
        line(ctx, center + x, base, center + x * 0.89, top + 0.17 * height, v, 0.6);
      }
    }
    prism(ctx, center, top, height, t, facing, day, enabled, boot);
    if (enabled) {
      projector(ctx, center, base, radius, t, day, true, p);
      ctx.save();
      if (!day) ctx.globalCompositeOperation = "lighter";
      const cycle = still ? 0.475 : (t * 0.235) % 1;
      const z = base - cycle * height * 0.84;
      const span = (0.33 - 0.19 * cycle + 0.09 * sin(cycle * 8)) * radius;
      const beam = ctx.createLinearGradient(center - span, z, center + span, z);
      for (const f of [0, 0.37, 0.63, 1]) beam.addColorStop(f, mist(day, f === 0 || f === 1 ? 0 : 0.39));
      line(ctx, center - span, z, center + span, z, beam, 1.28);
      flare(ctx, center, base, radius * 0.4, mist(day, 0.34));
      if (boot > 0.65) {
        ctx.globalAlpha = clamp((boot - 0.65) * 3);
        const offset = sin(facing * rad) * height * 0.045;
        const x0 = center + offset;
        shaft(ctx, x0, lamp, tx - x0, ty - lamp, t, day);
        const strength = 0.91 + 0.09 * cos(t * 4.4);
        flare(ctx, x0, lamp, height * 0.24, mist(day, 0.275 * strength));
        flare(ctx, x0, lamp, height * 0.091, mist(day, 0.71 * strength));
        flare(ctx, x0, lamp, height * 0.037, day ? "#71eaff" : "#f2ffff");
        const glint = height * 0.245 * strength;
        const gradient = ctx.createLinearGradient(x0 - glint, 0, x0 + glint, 0);
        gradient.addColorStop(0, mist(day, 0));
        gradient.addColorStop(0.5, day ? "#204aff" : "white");
        gradient.addColorStop(1, mist(day, 0));
        line(ctx, x0 - glint, lamp, x0 + glint, lamp, gradient, 1.04);
        const ret = (t * 0.88) % 1;
        ring(ctx, tx, ty, 9 + ret * 22, mist(day, 0.94 * (1 - ret)), 1.2, 0, tau, 1);
      }
      ctx.restore();
    }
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
