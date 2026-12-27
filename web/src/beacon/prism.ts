// An azimuthal LED lattice. The renderer knows only emitters: no faces,
// textures, outline pass, raster masks or connecting lines.
const { sin, cos, abs, min, max, round, PI } = Math;
const tau = 2 * PI;
const ice = 0,
  indigo = 1,
  rose = 2,
  white = 3;
const wall = 0,
  trim = 1,
  glass = 2,
  lens = 3,
  aerial = 4;
const stride = 8;
const sat = (x: number) => min(1, max(0, x));

// In tower coordinates the emitter is at y=235, the foot at y=894.
// Use integer sectors so the vertical runs stay registered when the tower tapers.
export function lattice(pitch: number, width = 1) {
  const azimuthPitch = pitch / width;
  const dots: number[] = [];
  let seed = 1927;
  function dot(y: number, r: number, theta: number, type: number, hue: number, power: number) {
    seed = (seed * 16807) % 2147483647;
    r *= width;
    dots.push(r * sin(theta), y, r * cos(theta), type, hue, power, seed / 2147483647, 1 / max(r, 1));
  }
  function row(
    y: number,
    r: number,
    hue = ice,
    power = 1,
    type = trim,
    n = max(8, round((tau * r) / azimuthPitch)),
  ) {
    for (let j = 0; j < n; j++) dot(y, r, (j * tau) / n, type, hue, power);
  }
  function run(a: number, b: number, fn: (y: number, u: number) => void, spacing = pitch) {
    const steps = max(1, round((b - a) / spacing));
    for (let i = 0; i <= steps; i++) fn(a + (i * (b - a)) / steps, i / steps);
  }
  function piers(top: number, end: number, r: number, n: number, hue: number, power: number, splay = 0) {
    run(top, end, (_, u) => {
      for (let k = 0; k < n; k++)
        dot(top + (end - top) * u, r + splay * u, ((k + 0.5) * tau) / n, glass, hue, power);
    });
  }

  // Finial, the signal mast and the stacked vents below it.
  run(24, 89, (y) => dot(y, 0, 0, aerial, y < 48 ? rose : ice, y < 42 ? 1.5 : 0.95));
  row(39, 7, rose, 1.1, aerial, 6);
  row(79, 10, ice, 1.15);
  row(90, 18, white);
  piers(97, 109, 16, 8, ice, 0.8);
  row(111, 26);
  // Swept copper-cap silhouette with twelve radial, luminous ribs.
  run(
    118,
    163,
    (y, u) => {
      const r = 24 + 84 * (0.47 * u + 0.53 * u * u);
      const count = 12 * max(2, round((tau * r) / (azimuthPitch * 12)));
      for (let j = 0; j < count; j++) {
        const rib = j % (count / 12) === 0;
        dot(y, r, (j * tau) / count, wall, rib ? white : ice, rib ? 1.15 : 0.76);
      }
    },
    pitch * 0.53,
  );
  row(168, 116, ice, 1.22);
  row(177, 113, indigo, 0.86);
  row(184, 90);
  // Open lantern. Only uprights and a floating, rotating Fresnel optic.
  piers(191, 284, 81, 8, ice, 1.18);
  piers(191, 284, 74, 8, indigo, 0.68);
  run(
    198,
    272,
    (y, u) => {
      const q = sin(u * PI);
      row(y, 8 + 25 * q, white, 0.9 + 0.45 * q, lens, max(8, round((28 * q * width * 6) / pitch)));
    },
    pitch * 0.88,
  );
  run(220, 250, (y) => dot(y, 0, 0, lens, white, 1.4));
  row(290, 90, ice, 1.05);
  row(298, 98, indigo, 0.95);

  // Cantilever gallery. The negative space between posts must stay open.
  row(270, 134, white, 1.05);
  row(288, 134, ice, 0.62);
  piers(276, 308, 134, 24, ice, 0.85);
  row(315, 141, ice, 1.23);
  row(323, 141, ice, 0.93);
  row(332, 135, indigo, 0.88);
  piers(337, 377, 124, 18, ice, 1, -53);
  row(372, 80);
  row(382, 76, white, 1.08);

  // One continuous, gently flared lattice. Two helical inlays wind around
  // the shell. Cut arched openings out of it instead of painting on windows.

  run(393, 828, (y, u) => {
    // Change the number of meridians at the two helical seams. This
    // keeps a similar pitch at the narrow top and the flared foot.
    const sectors = 8 * round((tau * (u < 0.32 ? 76 : u < 0.7 ? 97 : 122)) / (8 * azimuthPitch));
    const r = 68 + 58 * u + 12 * u ** 4;
    for (let j = 0; j < sectors; j++) {
      const a = (j * tau) / sectors;
      const dx = r * abs(Math.asin(sin(a * 2))) * 0.5;
      const gate = y > 689;
      const top = gate ? 742 : y > 542 ? 577 : 426;
      const half = gate ? 25 : 12;
      const dy = y - top;
      const cut = Math.hypot(dx, min(dy, 0)) - half;
      const sill = y - (gate ? 834 : top + 40);
      if (cut < 0 && sill < 0) continue;
      const edge = cut < pitch * 0.95 && sill < pitch;
      const phase = (u * 2 + a / tau + 0.07) % 1;
      const seam = phase > 0.54 && phase < 0.82;
      const accent = abs(phase - 0.54) < 0.021 || abs(phase - 0.82) < 0.018;
      const type = edge ? trim : wall;
      const hue = edge ? white : accent ? rose : seam ? indigo : ice;
      const level = edge ? 1.18 : accent ? 1.02 : seam ? 0.65 : 0.9;
      dot(y, r, a, type, hue, level);
    }
  });
  // Split plinth with vertical ventilation slots and a floating bottom lip.
  row(837, 145, ice, 1.1);
  row(846, 150, white, 1.03);
  piers(854, 875, 151, 48, ice, 0.81, 6);
  row(884, 166, indigo, 0.92);
  row(894, 170, ice, 1.24);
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

// Rotate the actual samples, then project. Back-facing dots transmit a small
// fraction of their energy; tangent dots dim to compensate for foreshortening.
export function project(points: Float32Array, frame: Exposure, emit: Emit) {
  const { time, yaw, boot, pulse, pure, live } = frame;
  const rise = 1 - boot;
  const a = yaw + rise ** 2 * 1.28;
  const s = sin(a),
    c = cos(a);
  const tilt = 0.115,
    st = sin(tilt),
    ct = cos(tilt);
  const rotor = time * 1.7;
  const sweep = 1.16 - ((time * 0.215) % 1) * 1.44;
  const flash = 1.1 - 1.18 * pulse;
  const blink = 0.77 + 0.23 * cos(time * 4);
  for (let i = 0; i < points.length; i += stride) {
    const type = points[i + 3]!;
    const px = points[i]!,
      py = points[i + 1]!,
      pz = points[i + 2]!;
    const seed = points[i + 6]!;
    let x = px * c + pz * s,
      z = pz * c - px * s,
      y = py;
    let hue = points[i + 4]!,
      energy = points[i + 5]!;
    if (boot < 1) {
      const k = sat((1 - py * 0.001) * 1.67 + 1.22 + seed * 0.43 - boot * 3.34);
      if (k >= 1) continue;
      const v = k * k;
      const az = seed * 32 + v * 3;
      x += v * (211 * cos(az) - x);
      z += v * (104 * sin(az) - z);
      y += (956 - y) * v;
      energy *= 1 - k * k * k;
      if (k > 0.3) hue = seed > 0.8 ? rose : ice;
    }
    const inv = boot < 1 ? 1 / max(1, Math.hypot(x, z)) : points[i + 7]!;
    const nx = x * inv,
      nz = z * inv;
    if (type === aerial) energy *= blink;
    else if (type === lens) {
      energy *=
        (0.83 + 0.18 * cos(py * 0.18 - rotor * 2) + 0.21 * (nx * cos(rotor) + nz * sin(rotor))) *
        (nz < 0 ? 0.48 : 1);
    } else {
      const side = 1 - abs(nz);
      // Cyan key light, electric blue penumbra and a narrow magenta rim.
      const light = 0.78 - 0.34 * nx + 0.12 * max(0, nz);
      if (nx > 0.72 && hue === ice) hue = rose;
      if (type === glass) energy *= nz < 0 ? 0.36 : 1;
      else if (nz < 0) energy *= type === trim ? 0.19 : 0.075;
      else energy *= (type === trim ? 1 : light) * (0.99 - 0.53 * side ** 4);
      if (nx > 0.72 && nz > 0) energy += 0.21;
      if (live) {
        const dy = py * 0.001;
        const signal = pulse > 0 ? max(0, 1 - abs(dy - flash) * 19) : 0;
        const scan = max(0, 1 - abs(dy - sweep) * 40);
        if (nz > 0) {
          // Only a thin band of the wall sheds and recaptures dots on a
          // change of device. The running light alone moves while idle.
          if (type === wall && signal > 0 && !pure) {
            const delta = signal * signal * seed * seed;
            x += nx * delta * 48;
            z += nz * delta * 48;
            y -= delta * 16;
          }
          energy += 0.66 * scan + 0.56 * signal;
          if (signal > 0.49 || scan > 0.51) hue = white;
        }
      }
    }
    if (energy < 0.055) continue;
    const depth = z * ct - (y - 500) * st;
    const scale = 5200 / (5200 - depth);
    emit(x * scale, 500 + ((y - 500) * ct + z * st) * scale, hue, energy * (0.91 + 0.15 * seed));
  }
  if (!pure && live) {
    // Two filaments of waterborne data. Varying angular speed and the
    // depth fade leave the openings and the lantern completely clear.
    for (let i = 0; i < 580; i++) {
      const f = (i * 0.618034 + 0.096 * time) % 1;
      const strand = i % 2,
        az = f * 5.8 + strand * PI + time * 0.29;
      const radius = 206 + 42 * sin(PI * f) + sin(i * 29.13) * (5 + 31 * f);
      const x = radius * cos(az),
        z = radius * sin(az);
      const y = 936 - f * 642 + z * 0.117 + sin(i * 36.5) * (6 + f * 41);
      const edge = sat((abs(x) - 114 - 0.1 * (y - 300)) * 0.017);
      const energy = boot * edge * (0.45 + 0.32 * cos(i * 14.7)) * (1 - f * f) * (0.72 + 0.28 * sin(az));
      if (energy > 0.057) emit(x, y, strand === 0 ? ice : rose, energy);
    }
  }
}

const night = [
  [6, 197, 255],
  [101, 91, 255],
  [255, 53, 163],
  [128, 248, 255],
];
const noon = [
  [0, 77, 158],
  [70, 35, 186],
  [181, 4, 103],
  [0, 45, 97],
];

// A radial point spread function sampled at subpixel centres. A bright point
// has a tiny penumbra. The inspection view explicitly drops that penumbra.
function colours(day: boolean) {
  const table = new Uint8ClampedArray(4 * 256 * 4);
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
    ctx.drawImage(layer, round((x - w / 2) * dpr) / dpr, round(y * dpr) / dpr, w, size);
  };
}
