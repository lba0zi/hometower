// All coordinates are in a thousand-unit projector volume. Positive depth
// faces the viewer. Draw the two halves of each orbit around its occluder.
type Point = [number, number];
const { cos, sin, PI, abs, max, pow } = Math;
const tau = PI * 2;
export function prism(
  c: CanvasRenderingContext2D,
  x: number,
  y: number,
  size: number,
  t: number,
  heading: number,
  sun: boolean,
  live: boolean,
  boot: number,
) {
  c.save();
  c.translate(x, y);
  c.scale(size / 1000, size / 1000);
  const yaw = 0.17 + sin(t * 0.41) * 0.054 + sin((heading * PI) / 180) * 0.093;
  const cyan = sun ? "#003d9c" : "#43f4ff",
    ice = sun ? "#057aca" : "#d1ffff",
    pink = sun ? "#7a19c3" : "#fc69f6",
    blue = sun ? "#405fc7" : "#568bff";
  const unit = max(1, 630 / size);
  function pt(y: number, r: number, a: number): Point {
    const z = cos(a) * r,
      k = 1720 / (1720 - z);
    return [r * sin(a) * k, y + z * (0.064 + 0.000165 * y) * k];
  }
  function stroke(points: Point[], ink: string, width = 1, a = 1) {
    const first = points[0];
    if (!first) return;
    c.beginPath();
    c.moveTo(...first);
    for (let i = 1; i < points.length; i++) c.lineTo(...points[i]!);
    c.globalAlpha = a;
    c.strokeStyle = ink;
    c.lineWidth = width * unit;
    c.stroke();
  }
  function seg(p: Point, q: Point, ink = cyan, width = 1, opacity = 1) {
    stroke([p, q], ink, width, opacity);
  }
  function fill(points: Point[], col: string, opacity: number) {
    c.globalAlpha = opacity;
    c.beginPath();
    c.moveTo(...points[0]!);
    for (const p of points.slice(1)) c.lineTo(...p);
    c.closePath();
    c.fillStyle = col;
    c.fill();
  }
  function loop(y: number, r: number, col: string, w = 1, op = 1, start = 0, end = tau) {
    const steps = Math.ceil(12 * (end - start));
    const p: Point[] = [];
    for (let i = 0; i <= steps; i++) p.push(pt(y, r, start + ((end - start) * i) / steps));
    stroke(p, col, w, op);
  }
  function halo(x: number, y: number, r: number, col: string, op: number) {
    const g = c.createRadialGradient(x, y, 0, x, y, r);
    g.addColorStop(0, col);
    g.addColorStop(1, "transparent");
    c.fillStyle = g;
    c.globalAlpha = op;
    c.fillRect(x - r, y - r, 2 * r, 2 * r);
  }
  function shell(y: number, z: number, u: number, v: number, phase: number, N = 12, energy = 0.8) {
    // Transparent faceted shell with a grazing highlight on each bevel.
    for (let i = 0; i < N; i++) {
      const a = phase + (tau * i) / N,
        b = a + tau / N,
        m = (a + b) * 0.5;
      if (cos(m) < 0) continue;
      const A = pt(y, u, a),
        B = pt(y, u, b),
        C = pt(z, v, b),
        D = pt(z, v, a);
      const edge = pow(abs(sin(m)), 4),
        highlight = pow(0.5 + 0.5 * cos(m * 2.4 + 1.33), 9);
      fill([A, B, C, D], sun ? "#f4fdff" : "#050b32", 0.82);
      fill([A, B, C, D], sin(m) > 0.37 ? pink : cyan, (0.075 + edge * 0.58 + highlight * 0.22) * energy);
      stroke([D, A, B, C], sin(m) > 0.55 ? pink : cyan, 1.02, 0.34 + edge * 0.48);
      seg(A, D, ice, 0.45, 0.54 * highlight);
    }
    loop(y, u, cyan, 1.1, 0.87, -PI / 2, PI / 2);
    loop(z, v, blue, 0.85, 0.52, -PI / 2, PI / 2);
  }
  function band(y: number, r: number, h: number, ink: string, spin: number) {
    shell(y, y + h, r, r - 1, yaw, 24, 0.91);
    loop(y, r, ink, 2.65, 0.9);
    loop(y, r + 1, ink, 8, 0.14);
    loop(y + h, r, ice, 0.9, 0.78, -PI / 2, PI / 2);
    for (let i = 0; i < 24; i++) {
      const a = spin + (i * tau) / 24;
      if (cos(a) > 0.08) seg(pt(y + 2, r, a), pt(y + h - 1, r, a), i % 4 ? ink : ice, i % 4 ? 1 : 2.5, 0.76);
    }
  }
  function orbit(front: boolean) {
    const a = front ? -PI / 2 : PI / 2;
    for (const [center, radius, k] of [
      [237, 186, 0.21],
      [729, 207, -0.16],
    ] as const) {
      const coords: Point[] = [];
      for (let i = 0; i <= 110; i++) {
        const theta = a + (PI * i) / 110,
          [x, z] = pt(center, radius, theta);
        coords.push([x, z + x * k + sin(theta + t * 0.54) * 11]);
      }
      stroke(coords, blue, 0.77, front ? 0.66 : 0.39);
      const at = (center === 237 ? t * 0.25 : -t * 0.19) + center;
      for (let i = 0; i < 3; i++) {
        const u = at + (i * tau) / 3;
        if (cos(u) > 0 !== front) continue;
        const [x, z] = pt(center, radius, u),
          v = z + x * k + sin(u + t * 0.54) * 11,
          ink = i === 0 ? pink : cyan;
        halo(x, v, 16, ink, 0.82);
        c.globalAlpha = 1;
        c.fillStyle = ice;
        c.fillRect(x - 2.7, v - 2.7, 5.4, 5.4);
      }
    }
  }
  const cut = 960 - boot * 980;
  c.save();
  if (boot < 1) {
    c.beginPath();
    c.rect(-500, cut, 1000, 1100);
    c.clip();
  }
  c.lineJoin = "round";
  halo(0, 520, 352, blue, sun ? 0.12 : 0.22);
  halo(0, 233, 214, cyan, sun ? 0.1 : 0.18);
  orbit(false);
  // Projection column and floating magnetic collars.
  for (let i = 0; i < 51; i++) {
    const q = i * 0.622 + t * 0.087;
    seg(pt(912, 212, q), pt(681, 122, q), q % 6 > 4 ? pink : cyan, 0.7, 0.12 + 0.073 * cos(q * 15));
  }
  for (let i = 0; i < 4; i++) loop(904 + i * 12, 179 + i * 14, i === 2 ? pink : cyan, i === 2 ? 2 : 1, 0.47);
  for (let i = 0; i < 8; i++) {
    const a = t * 0.18 * (i % 2 ? 1 : -1) + i * 0.84;
    loop(902, 226 + (i % 2) * 7, i % 3 ? cyan : pink, 2, 0.91, a, a + 0.35);
  }
  band(863, 177, 21, cyan, -0.2 * t);
  band(839, 156, 12, pink, 0.24 * t);
  // Visibly separated hovering decks. Circuits and registration marks
  // run on the tapered front panels, not on a rectangular texture.
  const R = (y: number) => 75 + (y - 359) * 0.134;
  for (let j = 0; j < 5; j++) {
    const lift = sin(t * 1.18 - j * 0.6) * 2 + (1 - boot) * j * 13;
    const u = 359 + 95 * j + lift,
      v = u + 85,
      r = R(u),
      s = R(v);
    loop(u - 4, r - 6, cyan, 4, 0.65);
    shell(u, v, r, s, yaw, 14, j % 2 ? 0.41 : 1.1);
    for (let i = 1; i < 15; i++)
      loop(u + i * 5.45, r + i * 0.73, j % 2 ? blue : cyan, 0.59, i % 3 ? 0.13 : 0.33, -1.54, 1.54);
    for (let i = -3; i <= 3; i++) {
      const a = yaw + ((i + 0.5) * tau) / 14;
      if (cos(a) < 0) continue;
      const ink = i === 2 ? pink : cyan;
      if (i === -1 || i === 1) {
        const pulse = 0.5 + 0.5 * cos(t * 2 - j * 0.92 + i * 0.61);
        seg(pt(u + 12, r + 2, a), pt(v - 12, s - 1, a), ink, 6, 0.14);
        seg(pt(u + 18, r + 3, a), pt(u + 52, r + 7.5, a), ice, 1.52, 0.46 + 0.53 * pulse);
        seg(pt(u + 54, r + 7, a), pt(v - 11, s - 1, a), ink, 1.07, 0.68);
      } else {
        const m = u + (j % 2 === 0 ? 23 : 53);
        for (let k = 0; k < 3; k++)
          seg(
            pt(m + k * 5, R(m + k * 5), a - 0.073),
            pt(m + k * 5, R(m + k * 5), a + 0.073),
            ink,
            1.12,
            0.68,
          );
      }
    }
    loop(v, s, j === 2 ? pink : cyan, 1.5, 0.88, -1.54, 1.54);
  }
  band(813, 146, 16, cyan, t * 0.21);
  shell(306, 359, 122, 77, yaw);
  for (let i = -4; i <= 3; i++) {
    const a = yaw + i * 0.413;
    seg(pt(311, 118, a), pt(353, 83, a), i > 1 ? pink : cyan, 1.4, 0.98);
  }
  band(286, 143, 19, cyan, t * 0.28);
  loop(281, 137, blue, 1, 0.6);
  // Rotating prism between the crown and the gallery.
  const rotor = (heading * PI) / 180 + t * 0.13;
  loop(201, 94, cyan);
  loop(278, 94, cyan);
  for (let i = 0; i < 10; i++) {
    const a = rotor + (i * tau) / 10;
    if (cos(a) < 0) seg(pt(186, 93, a), pt(286, 93, a), blue, 2, 0.8);
  }
  for (let k = 0; k < 14; k++) {
    const v = 194 + k * 6.28;
    loop(v, 50 + 20 * sin((k * PI) / 13), abs(k - 6) < 3 ? ice : cyan, 1.35, 0.55);
  }
  fill(
    [
      [0, 180],
      [43, 233],
      [0, 285],
      [-43, 233],
    ],
    ice,
    0.71,
  );
  halo(0, 235, 95, cyan, 0.65);
  for (let i = 0; i < 10; i++) {
    const a = rotor + (i * tau) / 10;
    if (cos(a) < 0) continue;
    seg(pt(186, 93, a), pt(286, 93, a), blue, 3, 0.94);
    seg(pt(186, 93, a + 0.012), pt(286, 93, a + 0.012), ice, 0.9, 0.94);
  }
  // Spire and stepped, overhanging roof. No bitmap or sprite sheets.
  band(170, 125, 16, cyan, -0.34 * t);
  shell(101, 164, 16, 122, yaw, 12, 1.17);
  loop(163, 127, pink, 1.55, 0.91);
  for (let i = 1; i < 6; i++) loop(101 + 10.4 * i, 16 + 17.6 * i, cyan, 0.83, 0.44, -PI / 2, PI / 2);
  band(93, 23, 9, ice, 0.45 * t);
  seg([0, 99], [0, 27], cyan, 2.1);
  seg([-15, 91], [-15, 56], blue, 1.2);
  seg([12, 96], [12, 65], pink, 0.8);
  halo(0, 27, 23, pink, 0.97);
  halo(0, 27, 6, ice, 1);
  orbit(true);
  if (live) {
    const up = (t * 0.21) % 1;
    const pos = 845 - 505 * up;
    loop(pos, R(pos) + 7, cyan, 1.15, 0.58);
    for (let i = 0; i < 124; i++) {
      const n = (up + i * 0.75487) % 1,
        a = i * 13.73 + t * 0.084,
        r = R(836 - n * 470) + (i % 11) * 5;
      const [x, z] = pt(836 - n * 470, r, a);
      c.globalAlpha = 0.22 + 0.6 * pow(sin(n * PI), 4);
      c.fillStyle = i % 4 ? cyan : pink;
      c.fillRect(x, z, i % 5 ? 1.75 : 4, i % 8 ? 1.75 : 4);
    }
  }
  c.restore();
  if (boot < 1) {
    const d = 70 + cut * 0.147;
    seg([-d, cut], [d, cut], ice, 1.37);
    for (let i = 0; i < 110; i++) {
      const u = (boot * 4 + i * 0.261) % 1;
      const x = sin(i * 14.72 + boot) * d;
      seg([x, cut - u * 65], [x, cut - u * 57], i % 5 ? cyan : pink, 1, 1 - u);
    }
  }
  c.restore();
}
