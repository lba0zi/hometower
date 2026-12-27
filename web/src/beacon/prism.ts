// Light field for the beacon. Spatial coordinates are in thousandths of
// the projection height, measured down from the top of the display.
const { sin, cos, abs, round, max, min, PI } = Math;
const tau = 2 * PI;
const sat = (x: number) => max(0, min(1, x));
const ice = 0,
  indigo = 1,
  rose = 2,
  white = 3,
  blue = 4,
  mint = 5;
const stream = 0,
  iris = 1,
  halo = 2,
  spark = 3,
  shard = 4,
  spray = 5;
const stride = 8;
export const focusY = 234;
type Vector = [number, number, number];
type Rail = [Vector, Vector, Vector, Vector];

function curve([a, b, c, d]: Rail, u: number): Vector {
  const q = 1 - u,
    A = q * q * q,
    B = 3 * q * q * u,
    C = 3 * q * u * u,
    D = u * u * u;
  return [
    A * a[0] + B * b[0] + C * c[0] + D * d[0],
    A * a[1] + B * b[1] + C * c[1] + D * d[1],
    A * a[2] + B * b[2] + C * c[2] + D * d[2],
  ];
}

export function lattice(pitch: number, width = 1) {
  const dots: number[] = [];
  let seed = 7583;
  const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  function add(x: number, y: number, z: number, kind: number, ink: number, gain: number, u = 0, v = 0) {
    dots.push(width * x, y, width * z, kind, ink, gain, u, v);
  }
  // A ruled surface between two independent spatial curves. A filament
  // never wraps back onto itself. The space between the sheets stays open.
  function veil(
    left: Rail,
    right: Rail,
    bands: number,
    ink: number,
    rim: number,
    strength: number,
    id: number,
  ) {
    const tracks = max(6, round((bands * width) / pitch)),
      steps = round(710 / pitch);
    for (let i = 0; i <= steps; i++) {
      const u = i / steps;
      const a = curve(left, u),
        b = curve(right, u);
      for (let j = 0; j <= tracks; j++) {
        const v = j / tracks,
          q = 1 - v;
        // Staggered ends fragment into the field above the sea.
        const cut = 0.103 * (0.5 + 0.5 * sin(33 * v + id)) + 0.011 * (j % 5);
        if (u > 1 - cut && j > 0 && j < tracks && rnd() < (u - 1 + cut) * 10) continue;
        if (j % 10 === 7 || j % 10 === 8) continue;
        const seam = j === 0 || j === tracks;
        const lip = v < 0.085 || v > 0.925;
        const x = q * a[0] + v * b[0],
          y = q * a[1] + v * b[1];
        const z = q * a[2] + v * b[2] + 25 * sin(PI * v) * sin(PI * u);
        const hue = seam ? (j === 0 ? white : rim) : lip ? rim : ink;
        const gain =
          (seam ? 1.15 : lip ? 0.83 : j % 5 === 0 ? 0.72 : 0.46 + 0.17 * cos(9 * v + u * 4)) *
          (0.87 + 0.22 * rnd());
        add(x, y, z, stream, hue, strength * gain, v, id);
      }
    }
  }

  // The two main strokes cross at different depths and release into widely
  // separated tails. Two offset folds continue around the reverse side.
  veil(
    [
      [37, 319, 8],
      [214, 593, 64],
      [-101, 567, 49],
      [-169, 895, 4],
    ],
    [
      [35, 349, 11],
      [77, 530, 90],
      [-66, 563, 79],
      [-137, 871, 40],
    ],
    105,
    ice,
    mint,
    1.12,
    0,
  );
  veil(
    [
      [-17, 385, -18],
      [-224, 590, -42],
      [113, 725, -30],
      [164, 885, 2],
    ],
    [
      [-25, 360, -34],
      [-94, 546, -87],
      [-60, 538, -58],
      [112, 899, -49],
    ],
    78,
    indigo,
    rose,
    1.08,
    1,
  );
  veil(
    [
      [-82, 336, -21],
      [-163, 484, -76],
      [-89, 593, -127],
      [-154, 728, -53],
    ],
    [
      [-102, 392, -22],
      [-119, 485, -63],
      [-51, 548, -93],
      [-139, 750, -19],
    ],
    39,
    blue,
    ice,
    0.6,
    2,
  );
  veil(
    [
      [61, 430, 4],
      [202, 491, 18],
      [79, 655, -64],
      [146, 789, -51],
    ],
    [
      [117, 490, 14],
      [156, 561, 0],
      [86, 603, -96],
      [98, 713, -101],
    ],
    37,
    blue,
    ice,
    0.68,
    3,
  );

  // A hollow, pulsating iris. Latitude samples on the far side remain
  // visible through the near side. The central flash has no solid surface.
  const parallels = round(187 / pitch);
  for (let i = 0; i < parallels; i++) {
    const p = Math.asin(((i + 0.5) * 2) / parallels - 1);
    const r = 48 * (1 - abs(sin(p)));
    const count = max(6, round((tau * r * width) / pitch));
    for (let j = 0; j < count; j++) {
      const theta = (j * tau) / count;
      add(
        r * sin(theta),
        focusY + 85 * sin(p),
        r * cos(theta),
        iris,
        i % 5 === 0 ? white : ice,
        0.94,
        theta,
        p,
      );
    }
  }
  // An oblique, interrupted magnetic orbit with travelling index marks.
  // The outboard arc leans up and cuts past the source without enclosing it.
  function orbit(r: number, angle: number, lean: number, ink: number, lines: number) {
    const count = round((tau * r * width) / pitch);
    for (let i = 0; i < count; i++) {
      const a = (i * tau) / count,
        q = (a + 1.7) % (PI * 0.5);
      if (q < 0.102 || (a > 2.4 && a < 2.91)) continue;
      const n = lines + (i % 12 === 0 ? 3 : 0);
      for (let j = 0; j < n; j++) {
        const radius = r - (j + 0.5) * pitch;
        const x = radius * cos(a),
          z = radius * sin(a);
        const y = z * sin(lean);
        add(
          x * cos(angle) - y * sin(angle),
          focusY + x * sin(angle) + y * cos(angle),
          z * cos(lean),
          halo,
          j === 0 ? ink : j >= lines ? white : blue,
          j === 0 ? 0.94 : j >= lines ? 0.77 : 0.41,
          a,
          angle,
        );
      }
    }
  }
  orbit(149, -0.33, 0.2, ice, 3);
  orbit(164, -0.33, 0.2, indigo, 1);
  orbit(126, -0.36, 0.55, rose, 2);

  // Sparse axial flashes and displaced shards, separated from the caustic.
  for (let i = 0; i < 23; i++) {
    const side = i % 2 === 0 ? 1 : -1;
    const y0 = i < 7 ? 24 + rnd() * 86 : 307 + rnd() * 441;
    const len = i < 7 ? 26 + rnd() * 65 : 41 + rnd() * 132;
    const x0 = side * (i < 7 ? rnd() * 14 : 2 + rnd() * 7);
    const z0 = (rnd() - 0.5) * 61;
    for (let j = 0; j < len; j += pitch) {
      const f = j / len;
      add(x0 * (1 - 0.47 * f), y0 + j, z0, shard, i % 4 === 0 ? rose : ice, 0.46 + 0.38 * f, f, i);
    }
  }
  for (let i = 0; i < 480; i++) {
    const a = rnd() * tau,
      r = 29 * rnd() ** 2;
    add(
      cos(a) * r,
      focusY + sin(a) * r * 0.44,
      (rnd() - 0.5) * 24,
      spark,
      white,
      1.13 - 0.58 * (r / 45),
      a,
      r,
    );
  }
  for (let i = 0; i < 1100; i++) {
    const a = rnd() * tau,
      r = 32 + rnd() * 112,
      k = rnd();
    add(r * cos(a), 0, r * sin(a), spray, i % 7 ? ice : rose, 0.26 + 0.52 * rnd(), k, a);
  }
  return new Float32Array(dots);
}

type Emit = (x: number, y: number, hue: number, energy: number) => void;
export interface Exposure {
  time: number;
  yaw: number;
  boot: number;
  pulse: number;
  pure: boolean;
  live: boolean;
}

export function project(points: Float32Array, frame: Exposure, emit: Emit) {
  const { time, yaw, boot, pure, live, pulse } = frame;
  const t = live ? time : 0;
  const angle = yaw + (1 - boot) ** 2 * 1.48;
  const ca = cos(angle),
    sa = sin(angle);
  const phase = t * 2.1,
    beat = cos(t * 2.72);
  const wave = 1 - pulse;
  const travel = (t * 0.42) % 1;
  const tilt = 0.07,
    down = sin(tilt),
    foreshorten = cos(tilt);
  const rim = 0.044 * sin(0.79 * t);
  const lean = sin(rim),
    level = cos(rim);
  const rot = t * 0.57,
    rx = cos(rot),
    rz = sin(rot);
  for (let i = 0; i < points.length; i += stride) {
    let x = points[i]!,
      y = points[i + 1]!,
      z = points[i + 2]!;
    const kind = points[i + 3]!,
      u = points[i + 6]!,
      v = points[i + 7]!;
    let hue = points[i + 4]!,
      energy = points[i + 5]!;
    if (kind === stream) {
      const f = (y - 300) / 600;
      const wind = sin(f * 5.6 + t * 0.87 + v * 2.7);
      const flow = (f + travel + 0.26 * v + 0.11 * u) % 1;
      const glint = max(0, 1 - abs(flow - 0.68) * 12);
      const delta = wave > 0 && pulse > 0 ? max(0, 1 - abs(f - wave) * 6.7) : 0;
      const lift = sin(PI * f);
      // Twist each sheet around the optical axis rather than sliding a flat
      // texture upward. A device change rolls a bright fold through it.
      const twist = 0.146 * wind + 0.145 * delta;
      const sn = sin(twist),
        cs = cos(twist);
      const xx = x * cs + z * sn;
      z = z * cs - x * sn;
      x = xx + lift * (5 + 7 * u) * wind;
      y += 6.5 * wind * lift;
      energy *= 0.84 + 0.2 * wind + 0.62 * glint + delta * 0.84;
      if (delta > 0.55 || (glint > 0.73 && hue === ice)) hue = white;
    } else if (kind === iris) {
      const swell =
        1 + 0.05 * beat + 0.053 * sin(4 * u + phase) * cos(v * 3) + 0.12 * max(0, 1 - abs(wave - 0.12) * 8);
      const xx = x * rx + z * rz;
      z = (z * rx - x * rz) * swell;
      x = xx * swell;
      y = focusY + (y - focusY) * swell;
      energy *= 0.76 + 0.2 * sin(phase + v * 11);
      if (abs(v) < 0.092) hue = white;
    } else if (kind === halo) {
      const dy = y - focusY;
      const yy = x * lean + dy * level;
      x = x * level - dy * lean;
      y = focusY + yy;
      const run = cos(u * 2 + t * (v < -0.5 ? 1.9 : -1.5));
      energy *= 0.66 + 0.29 * run + 0.55 * max(0, run * 6 - 5);
      if (run > 0.96) hue = white;
    } else if (kind === shard) {
      const head = (t * 0.67 + v * 0.76 + u * 0.81) % 1;
      energy *= 0.15 + 0.62 * head ** 3;
      y += 11 * sin(0.87 * t + v);
    } else if (kind === spark) {
      energy *= 0.96 + 0.14 * beat;
    } else {
      const f = (u + t * 0.126) % 1;
      const radius = (0.1 + 0.99 * (1 - f)) * (1 + 0.09 * sin(v * 9));
      const a = 2.2 * f + 0.16 * t;
      const xx = (x * cos(a) + z * sin(a)) * radius;
      z = (z * cos(a) - x * sin(a)) * radius;
      x = xx;
      y = 895 - 613 * f;
      energy *= sin(f * PI) * 0.68;
    }
    if (boot < 1) {
      const delay = sat((905 - y) / 900);
      const k = sat(1.21 + delay * 1.73 + 0.37 * (0.5 + 0.5 * cos(i * 12.3)) - 3.4 * boot);
      if (k >= 1) continue;
      const f = k * k,
        az = i * 0.66 + f * 2;
      x += (217 * cos(az) - x) * f;
      z += (76 * sin(az) - z) * f;
      y += (963 - y) * f;
      energy *= 1 - k * k * k;
    }
    const px = x * ca + z * sa,
      depth = z * ca - x * sa;
    if (kind === stream) {
      energy *= 0.61 + 0.47 * sat(0.53 + depth * 0.006);
    } else if (kind === iris) {
      const limb = sat(1 - abs(depth) * 0.017);
      energy *= depth < 0 ? 0.21 + 0.62 * limb : 0.33 + 0.84 * limb;
      if (px > 27 && hue !== white) hue = rose;
    } else if (kind === halo && depth < 0) energy *= 0.55;
    if (energy < 0.057) continue;
    const scale = 5500 / (5500 - depth * foreshorten + (y - focusY) * down);
    emit(px * scale, focusY + ((y - focusY) * foreshorten + depth * down) * scale, hue, energy);
  }
  if (pure || !live) return;
  // Detached, outward-moving radio echoes. Their gaps expand in perspective.
  for (let k = 0; k < 3; k++) {
    const f = (time * 0.24 + k / 3) % 1;
    const r = 142 + f * 133;
    for (let j = 0; j < 264; j++) {
      const a = (j * tau) / 264 + 0.18 * time,
        x = r * cos(a);
      const edge = sat((abs(x) - 91) * 0.013);
      const intensity = boot * edge * (1 - f) * (0.44 + 0.21 * cos(6 * a + t));
      if (intensity > 0.04)
        emit(x, focusY - 0.29 * x + 0.17 * r * sin(a), j % 17 < 3 ? rose : ice, intensity);
    }
  }
}

const night = [
  [6, 197, 255],
  [101, 91, 255],
  [255, 53, 163],
  [128, 248, 255],
  [47, 108, 255],
  [20, 255, 212],
];
const noon = [
  [0, 77, 158],
  [70, 35, 186],
  [181, 4, 103],
  [0, 45, 97],
  [28, 63, 207],
  [0, 106, 120],
];

// A radial point spread function sampled at subpixel centres. A bright point
// has a tiny penumbra. The inspection view explicitly drops that penumbra.
function colours(day: boolean) {
  const table = new Uint8ClampedArray(night.length * 256 * 4);
  (day ? noon : night).forEach(([r, g, b], h) => {
    for (let i = 0; i < 256; i++) {
      const n = (256 * h + i) * 4;
      const gain = day ? 0 : sat((i - 151) / 104) * 0.86;
      table[n] = r! + (255 - r!) * gain;
      table[n + 1] = g! + (255 - g!) * gain;
      table[n + 2] = b! + (255 - b!) * gain;
      table[n + 3] = min(255, i * 1.61);
    }
  });
  return table;
}
export const colourCount = night.length;
const palettes = [colours(false), colours(true)] as const;

export function samplePitch(size: number, dpr: number) {
  // Protect the gaps between emitters on low-DPI screens. On a high-DPI
  // display trade a little more geometry for finer angular detail.
  const gap = 2.72 / Math.sqrt(max(1, dpr));
  return min(10, max(3.75, round(((1000 * gap) / size) * 8) / 8));
}

// Resolve overlapping samples by peak intensity, preserving dark gaps even at the edges.
export function pointRenderer() {
  const layer = document.createElement("canvas");
  const brush = layer.getContext("2d")!;
  // A low-frequency copy of the live point emissions lights the nearby mist.
  // No second model, mask or baked texture is involved.
  const spill = document.createElement("canvas"),
    scatter = spill.getContext("2d")!;
  scatter.imageSmoothingEnabled = true;
  let pixels: ImageData, peaks: Uint8Array, points: Float32Array;
  let spacing = 0,
    breadth = 0,
    ratio = 0,
    radius = 0,
    extent = 0,
    width = 0,
    height = 0;
  let palette = palettes[0],
    pure = false;
  const spread = new Uint8Array(256);
  function stamp(x: number, y: number, hue: number, power: number) {
    const cx = width * 0.5 + x * ratio - 0.5,
      cy = y * ratio - 0.5;
    const k = 1 / (radius * radius);
    const idx = hue * 1024;
    const data = pixels.data;
    const left = max(0, Math.ceil(cx - extent)),
      right = min(width - 1, Math.floor(cx + extent));
    const bottom = min(height - 1, Math.floor(cy + extent));
    for (let v = max(0, Math.ceil(cy - extent)); v <= bottom; v++) {
      const dy = (v - cy) ** 2;
      for (let u = left; u <= right; u++) {
        const q = (((u - cx) ** 2 + dy) * k * 24) | 0;
        if (q > 255) continue;
        const l = min(255, round(spread[q]! * power));
        const j = v * width + u;
        if (l <= peaks[j]!) continue;
        peaks[j] = l;
        const src = idx + l * 4;
        data[j * 4] = palette[src]!;
        data[j * 4 + 1] = palette[src + 1]!;
        data[j * 4 + 2] = palette[src + 2]!;
        data[j * 4 + 3] = palette[src + 3]!;
      }
    }
  }
  return (
    ctx: CanvasRenderingContext2D,
    x: number,
    y: number,
    size: number,
    span: number,
    dpr: number,
    day: boolean,
    frame: Exposure,
  ) => {
    const pitch = samplePitch(size, dpr);
    const resample = pitch !== spacing || span !== breadth;
    if (resample) {
      spacing = pitch;
      breadth = span;
      points = lattice(spacing, span);
    }
    const resolution = min(1450, round(size * max(1, dpr)));
    if (resample || resolution !== height || frame.pure !== pure) {
      height = layer.height = resolution;
      width = layer.width = 2 * Math.ceil(height * 0.29);
      ratio = height / 1000;
      spill.width = max(1, round(width / 9));
      spill.height = max(1, round(height / 9));
      scatter.imageSmoothingQuality = "high";
      pixels = brush.createImageData(width, height);
      peaks = new Uint8Array(width * height);
      pure = frame.pure;
      radius = max(0.73, spacing * ratio * (pure ? 0.251 : 0.268));
      extent = radius * (pure ? 1.42 : 3.24);
      for (let j = 0; j < 256; j++) {
        const q = j / 24;
        spread[j] = round(198 * sat(1.53 - q) + (pure ? 0 : 22 * Math.exp(-q * 0.41)));
      }
    }
    palette = day ? palettes[1] : palettes[0];
    pixels.data.fill(0);
    peaks.fill(0);
    project(points, frame, stamp);
    brush.putImageData(pixels, 0, 0);
    const w = (size * width) / height;
    if (!day && !pure && frame.live) {
      scatter.clearRect(0, 0, spill.width, spill.height);
      scatter.drawImage(layer, 0, 0, spill.width, spill.height);
      ctx.save();
      ctx.globalCompositeOperation = "lighter";
      ctx.globalAlpha = 0.44;
      ctx.drawImage(spill, x - w * 0.5, y, w, size);
      ctx.restore();
    }
    ctx.drawImage(layer, round((x - w / 2) * dpr) / dpr, round(y * dpr) / dpr, w, size);
  };
}
