// Atmospheric layers have the same cyan and rose emitters as the tower.
// Draw the stationary dome once. Only the mist and the water move.
type C = CanvasRenderingContext2D;
const { PI, sin, cos, min, max, exp } = Math;
const tau = 2 * PI;
const colour = (day: boolean, right: boolean) =>
  day ? (right ? "#6423a6" : "#004a99") : right ? "#dc69ff" : "#42dfff";

function bloom(c: C, x: number, y: number, w: number, h: number, tint: string, power: number) {
  c.save();
  c.translate(x, y);
  c.scale(w, h);
  const g = c.createRadialGradient(0, 0, 0, 0, 0, 1);
  g.addColorStop(0, tint);
  g.addColorStop(1, "transparent");
  c.globalAlpha = power;
  c.fillStyle = g;
  c.fillRect(-1, -1, 2, 2);
  c.restore();
}

export function dome(c: C, w: number, h: number, day: boolean) {
  let seed = 279;
  const noise = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const reach = min(h * 1.14, w * 0.63);
  c.save();
  if (!day) c.globalCompositeOperation = "lighter";
  for (const side of [-1, 1]) {
    const tint = colour(day, side > 0);
    c.fillStyle = tint;
    const cx = w * (0.5 + 0.35 * side);
    bloom(c, cx, 0.53 * h, w * 0.45, 0.105 * h, tint, day ? 0.08 : 0.14);
    bloom(c, cx, 0.5 * h, w * 0.47, 0.34 * h, tint, 0.065);
    for (let j = 0; j < w * 0.36; j++) {
      const a = noise(),
        b = noise();
      c.globalAlpha = (0.09 + noise() * 0.53) * (0.48 + a * 0.52);
      const pitch = 0.55 + noise() ** 4 * 1.15;
      c.fillRect(w * 0.5 + w * 0.5 * a * side, h * b * 0.52, pitch, pitch);
    }
    // Curved meridians converge on the horizon. Interleave brighter
    // registration points, leaving the central projection alone.
    for (let col = 0; col < w / 21; col++) {
      const u = (col + 0.5) * 10.5;
      for (let j = 0; j < (h * 0.552) / 8; j++) {
        const y = j * 8 + h * 0.006;
        const x = u * (1 + 0.44 * (1 - y / (h * 0.55)) ** 2);
        if (x > w * 0.51 || x < reach * 0.14) continue;
        const main = col % 6 === 0 && j % 4 === 0;
        const size = main ? 1.64 : 1.06;
        c.globalAlpha = (main ? 0.34 : 0.14) * min(1, x / (reach * 0.37)) * (0.38 + (1.04 * y) / h);
        c.fillRect(w * 0.5 + side * x, y, size, size);
      }
    }
    // Gentle ring segments crossing the sky behind the projection.
    for (let j = 0; j < 3; j++) {
      const r = min(reach * 0.71, h * 0.672) * (1 + j * 0.067);
      for (let i = 0; i < r * 0.42; i++) {
        const a = (i * 3.6) / r;
        const major = i % 15 === 0;
        c.globalAlpha = (major ? 0.41 : j === 1 ? 0.22 : 0.105) * min(1, a * 2);
        const n = major ? 2 : 1.1;
        c.fillRect(w * 0.5 + side * r * sin(a), h * 0.617 - r * 0.84 * cos(a), n, n);
      }
    }
  }
  c.restore();
}

// Dawn mist formed by overlapping sheets of particles with different
// wave lengths. Their phases drift independently of the nearer swell.
export function mistBank(c: C, w: number, h: number, t: number, day: boolean) {
  c.save();
  if (!day) c.globalCompositeOperation = "lighter";
  for (const side of [-1, 1]) {
    const tint = colour(day, side > 0);
    c.fillStyle = tint;
    for (let j = 0; j < 12; j++) {
      const u = j / 12;
      c.globalAlpha = (j % 4 === 0 ? 0.47 : 0.24) * (day ? 0.71 : 1);
      const dt = side * t * 0.29 + u * 1.87;
      for (let i = 0; i < w * 0.47; i += 3.2) {
        const x = w * 0.057 + i;
        const a = (x / w) * 15;
        const edge = min(1, x / (h * 0.55));
        const ripple = 0.071 * sin(a + dt) + 0.025 * cos(a * 2.7 - dt + u * 4.1) + 0.009 * sin(a * 6.3 + dt);
        const y = h * (0.526 - u * 0.039 + edge * ripple);
        const r = (0.62 + 0.67 * edge) * (j % 4 === 0 ? 1.23 : 1);
        c.fillRect(w * 0.5 + x * side, y, r, r);
      }
    }
  }
  c.restore();
}

// A context-independent point lattice also covers machines without WebGL.
export function fallbackSea(c: C, w: number, h: number, t: number, day: boolean) {
  c.save();
  if (!day) c.globalCompositeOperation = "lighter";
  for (const side of [-1, 1]) {
    c.fillStyle = colour(day, side > 0);
    for (let j = 0; j < h / 8 + 8; j++) {
      const u = (j * 8) / h;
      const depth = 5.3 / (1 + 1.64 * u);
      const pitch = 3.4 * (1 + 1.64 * u);
      const r = 1.22 + u * 0.92;
      for (let x = 0; x <= w * 0.5; x += pitch) {
        const a = ((side * x) / h) * depth;
        const wave =
          0.66 * sin(a * 1.97 + depth * 3.3 - 0.57 * t) + 0.34 * cos(a * 3.19 - depth * 4.09 - 0.8 * t);
        const edge = min(1, x / min(w * 0.42, h * 0.64));
        const y =
          h * (0.54 + 0.485 * u * (0.45 + 0.55 * u) - (0.011 + 0.072 * edge) * (0.34 + 0.94 * u) * wave);
        c.globalAlpha = (0.4 + wave * 0.24) * min(1, edge * 2) * (j % 6 === 0 ? 1 : 0.62);
        c.fillRect(w * 0.5 + x * side, y, r, r);
      }
    }
  }
  c.restore();
}

// The projection source stays on the plane of the water. Scattered samples
// climb from the rings to the illuminated underside without closing the gap.
export function emitter(
  c: C,
  x: number,
  y: number,
  height: number,
  foot: number,
  t: number,
  scan: number,
  day: boolean,
) {
  c.save();
  const cyan = colour(day, false);
  const pink = colour(day, true);
  const energy = day ? 0.76 : 1;
  const gap = max(1, y - foot);
  bloom(c, x, y, 0.36 * height, 0.042 * height, cyan, 0.24 * energy);
  bloom(c, x, foot, 0.207 * height, 0.032 * height, cyan, 0.17 * energy);
  const phase = scan || (t * 0.28) % 1;
  for (let band = 0; band < 5; band++) {
    const r = height * [0.151, 0.22, 0.272, 0.289, 0.302 + 0.177 * phase][band]!;
    const n = max(70, Math.ceil((tau * r) / 3.26));
    const strength = energy * [0.68, 0.42, 0.98, 0.49, (1 - phase) * 0.61][band]!;
    c.fillStyle = band === 1 || band === 3 ? pink : cyan;
    for (let i = 0; i < n; i++) {
      const a = (i * tau) / n;
      const head = 0.5 + 0.5 * cos(3 * a + t * (band % 2 ? 0.88 : -1.3));
      c.globalAlpha = strength * (0.4 + 0.6 * head);
      const size = (band === 2 ? 1.42 : 1) + 0.85 * head;
      const px = x + r * cos(a),
        py = y + r * sin(a) * 0.084 + sin(a * 9 - t * 1.6) * 0.83;
      c.fillRect(px, py, size, size * 0.8);
      if (i % 11 === 0 && band === 2) c.fillRect(px + 4 * cos(a), py + 0.95 * sin(a), 1.2, 1.2);
    }
  }
  for (let i = 0; i < 178; i++) {
    const u = (i * 0.618 + t * 0.43) % 1;
    const shift = sin(i * 138.28 + t * 0.09);
    const px = x + shift * height * (0.194 - 0.048 * u);
    c.globalAlpha = sin(PI * u) * (0.19 + 0.24 * cos(i * 5) ** 2) * energy;
    c.fillStyle = i % 6 === 0 ? pink : cyan;
    c.fillRect(px, y - u * gap - 0.01 * height, 1, 1.3);
  }
  // Broken specular return beyond the front edge of the projection.
  c.fillStyle = cyan;
  for (let i = 0; i < 96; i++) {
    const k = i / 96;
    const v = sin(i * 81.3 + 0.64 * t);
    c.globalAlpha = exp(-3.8 * k) * (0.42 + 0.22 * v);
    c.fillRect(x + v * height * (0.081 + 0.057 * k), y + k * 0.094 * height, 1.5 + 1.5 * v, 1.18);
  }
  c.restore();
}
