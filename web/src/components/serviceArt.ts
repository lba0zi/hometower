type Point = [number, number];
const { sin, cos, PI } = Math,
  tau = 2 * PI;
const colors = ["#68ff92", "#81968e", "#ff873f", "#ffcc68", "#9bb0b1"] as const;
export type SignalState = 0 | 1 | 2 | 3 | 4;
export function draw(cv: HTMLCanvasElement, i: number, s: SignalState, a: number) {
  const w = cv.clientWidth;
  if (!w) return;
  const W = Math.round(w * Math.min(devicePixelRatio * 1.4, 2.5)),
    H = Math.round((W * 184) / 300);
  if (cv.width !== W || cv.height !== H) {
    cv.width = W;
    cv.height = H;
  }
  const ctx = cv.getContext("2d");
  if (!ctx) return;
  const c = ctx,
    k: string = colors[s],
    hot = s === 0 ? "#ff8a40" : s === 1 || s === 4 ? k : "#ffe2a5",
    frozen = s === 1 || s === 4;
  c.setTransform(W / 300, 0, 0, H / 184, 0, 0);
  c.clearRect(0, 0, 300, 184);
  c.translate(150, 88);
  c.lineJoin = "round";
  c.lineCap = "round";
  function line(points: Point[], o = 1, l = 1, col = k, fill = false) {
    c.beginPath();
    points.forEach(([x, y], n) => (n ? c.lineTo(x, y) : c.moveTo(x, y)));
    if (fill) {
      c.globalAlpha = 1;
      c.fillStyle = "#040e09";
      c.fill();
    }
    c.strokeStyle = col;
    c.globalAlpha = o;
    c.lineWidth = l;
    c.stroke();
  }
  function arc(x: number, y: number, rx: number, ry = rx, o = 1, l = 1, col = k, start = 0, end = tau) {
    c.beginPath();
    c.ellipse(x, y, rx, ry, 0, start, end);
    c.strokeStyle = col;
    c.globalAlpha = o;
    c.lineWidth = l;
    c.stroke();
  }
  function dot(x: number, y: number, r = 2, col = k, o = 1) {
    c.globalAlpha = o;
    c.fillStyle = col;
    c.beginPath();
    c.arc(x, y, r, 0, tau);
    c.fill();
  }
  function box(x: number, y: number, w: number, h: number, o = 1, l = 1, fill = false) {
    line(
      [
        [x, y],
        [x + w, y],
        [x + w, y + h],
        [x, y + h],
        [x, y],
      ],
      o,
      l,
      k,
      fill,
    );
  }
  function packet(p: Point, q: Point, b: number) {
    const u = b % 1;
    for (let n = 0; n < 8; n++) {
      const z = u - n * 0.023;
      if (z >= 0) dot(p[0] + (q[0] - p[0]) * z, p[1] + (q[1] - p[1]) * z, n ? 1.3 : 2.5, n ? k : hot, 1 - n / 8);
    }
  }
  const seq = (n: number, fn: (j: number) => Point) => Array.from({ length: n }, (_, j) => fn(j));
  for (let j = -6; j <= 6; j++)
    line(
      [
        [j * 12, 48],
        [j * 24, 87],
      ],
      0.19,
      0.7,
    );
  for (const j of [48, 54, 62, 73, 87])
    line(
      [
        [-72 - (j - 48) * 1.8, j],
        [72 + (j - 48) * 1.8, j],
      ],
      0.15,
      0.7,
    );
  for (const x of [-132, 132])
    for (const y of [-64, 64])
      line(
        [
          [x - Math.sign(x) * 8, y],
          [x, y],
          [x, y - Math.sign(y) * 8],
        ],
        0.52,
        1,
      );
  for (let j = -4; j <= 4; j++)
    for (const x of [-132, 132])
      line(
        [
          [x, j * 10],
          [x - Math.sign(x) * (j ? 3 : 7), j * 10],
        ],
        0.4,
        0.8,
      );
  c.save();
  if (s === 2 && sin(a * 3) > 0.82) c.translate(2, 0);
  if (s === 3) {
    c.scale(0.83, 0.83);
    for (let j = 0; j < 3; j++) arc(0, 0, 96, 96, 0.9, 2, k, a * 2 + (j * tau) / 3, a * 2 + (j * tau) / 3 + 1.2);
  }
  c.shadowColor = k;
  c.shadowBlur = frozen ? 0 : 3;
  if (i === 0) {
    for (const sign of [-1, 1]) {
      c.save();
      c.translate(sign * 73, -6);
      c.transform(1, -sign * 0.135, 0, 1, 0, 0);
      for (let n = 4; n >= 0; n--) box(-36 + sign * n * 2, -31 - n * 2, 72, 56, n ? 0.48 : 1, n ? 1 : 1.8, true);
      box(-30, -25, 60, 43, 0.9, 1.1);
      line(
        [
          [-18, 26],
          [-20, 35],
          [-31, 39],
          [31, 39],
          [20, 35],
          [18, 26],
        ],
        0.9,
        1.5,
      );
      line(
        [
          [-22, -13],
          [-14, -6],
          [-22, 1],
        ],
        1,
        2,
      );
      if (sin(a * 5 + sign) > -0.5)
        line(
          [
            [-9, 1],
            [2, 1],
          ],
          1,
          2.7,
        );
      dot(25, 22, 1.6, hot);
      c.restore();
    }
    for (const d of [-1, 1]) {
      const p: Point = [-36 * d, d * 8 - 7],
        q: Point = [36 * d, d * 8 - 7];
      line([p, q], 0.55, 1.4);
      packet(p, q, a * 0.68 + (d > 0 ? 0.3 : 0));
    }
  } else if (i === 1) {
    for (let j = 0; j < 8; j++) {
      const h = (j * PI) / 4 + 0.13 * sin(a * 0.5),
        x = 93 * cos(h),
        y = 59 * sin(h);
      line(
        [
          [0, 0],
          [x, y],
        ],
        0.7,
        1.2,
      );
      packet([0, 0], [x, y], a * 0.55 + j * 0.36);
      arc(x, y, 10, 10, 0.55);
      dot(x, y, 3.6);
      arc(x, y, 13 + 3 * sin(a * 3 + j), 13 + 3 * sin(a * 3 + j), 0.28);
    }
    for (const rad of [18, 23, 30]) arc(0, 0, rad, rad, 0.9, 1.4);
    for (let n = 0; n < 3; n++) arc(0, 0, 35, 35, 0.9, 2, hot, a + (n * tau) / 3, a + (n * tau) / 3 + 0.55);
    dot(0, 0, 8, hot);
    dot(0, 0, 4, "#051007");
  } else if (i === 2) {
    const nodes: Point[] = [
      [-82, 40],
      [0, 59],
      [82, 40],
      [-75, -29],
      [75, -29],
      [0, -54],
      [0, 4],
    ];
    for (const [j, h] of [
      [0, 6],
      [1, 6],
      [2, 6],
      [3, 6],
      [4, 6],
      [5, 6],
      [3, 5],
      [4, 5],
      [3, 0],
      [4, 2],
    ] as const) {
      const p = nodes[j]!,
        q = nodes[h]!;
      line([p, q], 0.72, 1.4);
      packet(p, q, a * 0.48 + j * 0.23 + h * 0.12);
    }
    nodes.forEach(([x, y], j) => {
      const r = j === 6 ? 30 : 15;
      for (let l = 3; l >= 0; l--)
        line(
          [
            [x - r, y + l * 3],
            [x, y - r * 0.46 + l * 3],
            [x + r, y + l * 3],
            [x, y + r * 0.46 + l * 3],
            [x - r, y + l * 3],
          ],
          0.92,
          1,
          k,
          true,
        );
      dot(x, y, j === 6 ? 5 : 2.5, j === 6 ? hot : k);
    });
  } else if (i === 3) {
    const h = 0.69 + 0.23 * sin(a * 0.7);
    function p(x: number, y: number, z: number): Point {
      return [(x * cos(h) - z * sin(h)) * 1.1, (x * sin(h) + z * cos(h)) * 0.44 - y - 1];
    }
    const cube = (x: number, y: number, z: number) => {
      const face = seq(4, (n) => p(x + [-17, 17, 17, -17][n]!, y, z + [-17, -17, 17, 17][n]!));
      const down = face.map<Point>(([x, y]) => [x, y + 30]);
      for (const n of [1, 2]) line([face[n]!, face[n + 1]!, down[n + 1]!, down[n]!, face[n]!], 1, 1.25, k, true);
      line([...face, face[0]!], 1, 1.4, k, true);
      for (let j = -12; j <= 12; j += 6) line([p(x + j, y, z - 15), p(x + j, y, z + 15)], 0.53, 0.9);
      for (let j = -12; j <= 12; j += 6) line([p(x + j, y - 4, z + 17), p(x + j, y - 26, z + 17)], 0.6, 0.85);
      line([p(x + 17, y - 6, z - 12), p(x + 17, y - 6, z - 3)], 1, 2, hot);
    };
    for (const y of [-5, 32])
      for (const [x, z] of [
        [-20, -20],
        [20, -20],
        [-20, 20],
        [20, 20],
      ] as const)
        if (y < 0 || x !== z) cube(x, y + (y > 0 ? 4 * sin(a * 2 + x) : 0), z);
    cube(0, 59 + 5 * sin(a * 2), 0);
  } else if (i === 4) {
    const R = 60,
      spin = a * 0.36;
    const sphere = (h: number, b: number): Point => {
      const x = R * sin(h) * cos(b),
        z = R * cos(h) * cos(b);
      let y = R * sin(b);
      y = y * 0.973 + z * 0.23;
      return [x * 0.95 + y * 0.312, y * 0.95 - x * 0.312];
    };
    const orbit = (n: number): Point => [100 * cos(n), 25 * sin(n) - 31 * cos(n)];
    line(
      seq(65, (n) => orbit(PI + (n * PI) / 64)),
      0.6,
      1.3,
      hot,
    );
    dot(0, 0, 60, "#030b06");
    for (let j = -5; j <= 5; j++)
      line(
        seq(50, (n) => sphere((n * tau) / 49, (j * PI) / 12)),
        0.48,
        0.94,
      );
    for (let j = 0; j < 20; j++) {
      const h = (j * PI) / 10 + spin;
      line(
        seq(33, (n) => sphere(h, (n * PI) / 32 - PI / 2)),
        cos(h) > 0 ? 0.93 : 0.22,
        1,
      );
    }
    arc(0, 0, R, R, 1, 1.8);
    line(
      seq(66, (n) => orbit((n * PI) / 65)),
      1,
      1.4,
      hot,
    );
    const n = (a * 0.91) % tau;
    if (n < PI || Math.abs(cos(n)) > 0.63) dot(...orbit(n), 4, hot);
  } else if (i === 5) {
    for (let n = 2; n >= 0; n--) {
      const y = n * 32 - 34;
      for (let j = 6; j >= 0; j -= 2) arc(0, y + j, 74, 24, 0.76, 1.3);
      for (let r = 16; r <= 69; r += 9) arc(0, y, r, r * 0.32, 0.62, 0.85);
      arc(0, y, 58, 18.5, 1, 2.5, hot, a * 2 + n, a * 2 + n + 0.74);
    }
    const q: Point = [15 + 24 * sin(a * 1.9), -30 + 5 * cos(a * 1.9)];
    line([[88, 22], [88, -8], q], 1, 5);
    line([[88, -8], q], 1, 2, "#030805");
    dot(...q, 5, hot);
    if (s === 2) {
      line(
        [
          [-88, 8],
          [86, 8],
        ],
        0.8,
        1.2,
        hot,
      );
      line(
        [
          [-65, 12],
          [47, 12],
        ],
        0.6,
        1,
        hot,
      );
    }
  } else if (i === 6) {
    arc(0, 0, 66, 66, 0.54);
    arc(0, 0, 52, 52, 0.6);
    arc(0, 0, 70, 70, 0.84, 1, k, a, a + 1.5);
    for (let n = 0; n < 60; n++) {
      const h = (n * PI) / 30;
      line(
        [
          [(n % 5 ? 58 : 53) * sin(h), (n % 5 ? 58 : 53) * cos(h)],
          [63 * sin(h), 63 * cos(h)],
        ],
        0.95,
        n % 5 ? 1 : 2,
      );
    }
    for (const [h, r] of [
      [-1.1, 32],
      [0.92, 42],
      [a * 1.25 + 2.55, 48],
    ] as const)
      line(
        [
          [0, 0],
          [r * sin(h), -r * cos(h)],
        ],
        1,
        r === 48 ? 1.5 : 3,
        r === 48 ? hot : k,
      );
    dot(0, 0, 4, hot);
    for (const x of [-1, 1])
      for (let n = 0; n < 3; n++)
        arc(0, 0, 80 + 9 * n, 80 + 9 * n, 0.7, 1.4, k, (x < 0 ? PI : 0) - 0.35, (x < 0 ? PI : 0) + 0.35);
  } else {
    for (let j = 0; j < 4; j++) {
      c.rotate(PI / 2);
      for (let z = -3; z <= 3; z++) {
        const p: Point = [z * 11, 43],
          q: Point = [z * 11, 57],
          r: Point = [z * 15, 70];
        line([p, q, r], 0.8, 1.6);
        dot(...r, 2);
        packet(p, q, a + j * 0.32 + z * 0.12 + 2);
      }
    }
    for (const n of [44, 39, 29]) box(-n, -n, n * 2, n * 2, 0.95, 1.4);
    for (let j = 0; j < 5; j++)
      for (let l = 0; l < 5; l++) {
        c.globalAlpha = 0.3 + 0.65 * (0.5 + 0.5 * sin(a * 3 + j * 0.8 + l * 0.7));
        c.fillStyle = j === 2 && l === 2 ? hot : k;
        c.fillRect(j * 10 - 24, l * 10 - 24, 8, 8);
      }
  }
  c.restore();
  if (s === 2) {
    const y = sin(a * 2) * 42;
    line(
      [
        [-95, y],
        [95, y],
      ],
      0.55,
      1.3,
      hot,
    );
    line(
      [
        [-81, y + 3],
        [43, y + 3],
      ],
      0.35,
      1,
      k,
    );
  }
  c.globalAlpha = 1;
}
