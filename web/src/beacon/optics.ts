import { pointRenderer } from "./prism";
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
  const rx = narrow ? 0.372 + 0.152 * cos(rad * a) ** 2 : 0.341,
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
function shaft(c: C, x: number, y: number, dx: number, dy: number, time: number, day: boolean) {
  const len = Math.hypot(dx, dy);
  if (len < 3) return;
  c.save();
  c.translate(x, y);
  c.rotate(Math.atan2(dy, dx));
  if (!day) c.globalCompositeOperation = "lighter";
  const wide = min(len * 0.095, 60),
    end = len * 1.085;
  for (let i = 0; i < 12; i++) {
    const a = i / 11,
      b = wide * (0.08 + a * 0.93);
    const g = c.createLinearGradient(0, 0, end, 0);
    g.addColorStop(0, mist(day, 0.042));
    g.addColorStop(0.54, mist(day, 0.035));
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
  line(c, 0, 0, len, 0, mist(day, 0.41), 1);
  const u = ((time * 0.75) % 1) * len,
    g = c.createLinearGradient(u - 50, 0, u + 1, 0);
  g.addColorStop(0, mist(day, 0));
  g.addColorStop(1, day ? "#1638cf" : "#eaffff");
  line(c, max(0, u - 50), 0, u, 0, g, 1.65);
  flare(c, len, 0, 34, mist(day, 0.42));
  c.restore();
}
// A broken, expanding echo travels away from the turntable across the waves.
function projectorWake(c: C, x: number, y: number, height: number, t: number, scan: number, day: boolean) {
  const u = scan || (t * 0.34) % 1;
  const reach = (0.279 + u * 0.233) * height;
  for (let i = 0; i < 148; i++) {
    const a = (i * tau) / 148;
    const power = (1 - u) * (0.52 + 0.41 * sin(a * 9 - t * 2));
    const px = x + reach * cos(a),
      py = y + reach * 0.19 * sin(a);
    c.fillStyle = (i % 17 < 5 ? violet : mist)(day, power);
    c.fillRect(px, py, 1.55, 1.27);
  }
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
      if (late >= 8 && seaPixels > 140000) {
        seaPixels = Math.max(140000, seaPixels * 0.49);
        interval = seaPixels < 180000 ? 0.078 : 0.056;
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
      skyline(sc, w, h, day);
    }
    const center = w / 2;
    const height = model.pure
      ? min(h * (w < 620 ? 0.8 : 0.93), w * 1.8)
      : min(h * (w < 620 ? 0.762 : 0.902), w * 1.075);
    const top = h * (model.pure ? 0.537 : 0.49) - height * 0.5;
    const base = top + 0.934 * height,
      lamp = top + 0.238 * height;
    const facing = angle - (1 - boot) ** 2 * 125;
    const [tx, ty] = position(facing, w, h);
    const clean = String(wrap(Math.round(facing), 360)).padStart(3, "0") + "°";
    if (readout.textContent !== clean) readout.textContent = clean;
    if (!model.pure && tide && !lost && (fresh || still || t - seaTime > interval || t < seaTime)) {
      tide.draw(t, day, 0.54, base / h, height / h, model.stop ? -8 : (tx - center) / h);
      seaTime = t;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const enabled = !model.stop;
    const pulse = enabled && !still ? clamp((now - pulseStart) / 870) : 1;
    const rest = -0.31 + 0.26 * sin(0.41 * t);
    const yaw = model.pure ? spin : rest + sin(facing * rad) * 0.23;
    if (!model.pure) {
      ctx.drawImage(sky, 0, 0, w, h);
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
        flare(ctx, center, base, height * 0.245, mist(day, 0.135 * power));
        projectorWake(ctx, center, base, height, t, p, day);
        if (boot > 0.68) {
          ctx.globalAlpha = clamp((boot - 0.68) * 3.125);
          shaft(ctx, center, lamp, tx - center, ty - lamp, t, day);
          flare(ctx, center, lamp, height * 0.157, mist(day, 0.3 * power));
          flare(ctx, center, lamp, height * 0.044, mist(day, 0.46 * power));
          const ret = (t * 0.88) % 1;
          ring(ctx, tx, ty, 9 + ret * 22, mist(day, 0.94 * (1 - ret)), 1.2, 0, tau, 1);
        }
        ctx.restore();
      }
    }
    drawPoints(ctx, center, top, height, dpr, day, {
      time: t,
      yaw,
      boot,
      pulse,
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
