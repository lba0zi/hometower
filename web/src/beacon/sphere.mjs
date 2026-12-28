// The component owns the clock. Only camera and projection change on navigation.
import { sigil, wordmarkPaths as letters } from "../components/BrandMark";
const tau = 2 * Math.PI,
  clamp = (x) => Math.max(0, Math.min(1, x));
export function projection(g) {
  const mark = new Path2D(sigil);
  const outlines = letters.map(([x, d]) => [x, new Path2D(d)]);
  let theta, spin, pose, weights, stopped, sweep, count, mobile;
  const { sin, cos, PI, abs } = Math;
  const neon = "#61ff8a",
    fire = "#ff8b3e",
    white = "#efffe9";
  const smooth = (t) => clamp(t) ** 2 * (3 - 2 * clamp(t));
  const rgbGrad = (gradient, pairs) => {
    for (const [k, v] of pairs) gradient.addColorStop(k, v);
    return gradient;
  };
  const shade = (y, h, pairs) => rgbGrad(g.createLinearGradient(0, y, 0, y + h), pairs);
  function glow(x, y, r, color, strength = 1) {
    const gradient = rgbGrad(g.createRadialGradient(x, y, 0, x, y, r), [
      [0, color],
      [1, color + "00"],
    ]);
    g.save();
    g.globalAlpha *= strength;
    g.fillStyle = gradient;
    g.fillRect(x - r, y - r, r * 2, r * 2);
    g.restore();
  }
  function pathLine(color, width, a = 1) {
    g.save();
    g.globalAlpha *= clamp(a);
    g.strokeStyle = color;
    g.lineWidth = width;
    g.stroke();
    g.restore();
  }
  function line(x, y, endX, endY, col, w = 1, a = 1) {
    g.beginPath();
    g.moveTo(x, y);
    g.lineTo(endX, endY);
    pathLine(col, w, a);
  }
  function ring(x, y, r, col, w = 0.7, a = 1, start = 0, end = tau) {
    g.beginPath();
    g.arc(x, y, r, start, end);
    pathLine(col, w, a);
  }
  function beam(col, width = 1, light = 1) {
    pathLine(col, width * 9, 0.04 * light);
    pathLine(col, width * 4, 0.11 * light);
    pathLine(col, width, light);
  }
  function paintStar(x, y, r, col, glint = true) {
    glow(x, y, r * 4.1, col, 0.2);
    glow(x, y, r * 2.1, col, 0.72);
    g.save();
    g.translate(x, y);
    g.fillStyle = col;
    g.beginPath();
    g.arc(0, 0, r * 0.76, 0, tau);
    g.fill();
    if (glint) {
      g.beginPath();
      for (let i = 0; i < 8; i++) {
        const a = (i * PI) / 4,
          rad = i % 2 ? 0.22 * r : (i % 4 ? 1.95 : 2.95) * r;
        g.lineTo(rad * cos(a), rad * sin(a));
      }
      g.closePath();
      g.fillStyle = "#faffea";
      g.fill();
    }
    g.restore();
  }
  function gleam(x, y, s, amount) {
    if (amount < 0.01) return;
    g.save();
    g.translate(x, y);
    g.globalAlpha *= clamp(amount);
    g.scale(s, s);
    glow(0, 0, 14, "#92ffd6", 0.55);
    g.transform(1, 0, -0.22, 1, 0, 0);
    g.beginPath();
    g.moveTo(-22, 0);
    g.lineTo(-1.3, -1.1);
    g.lineTo(0, -14);
    g.lineTo(1.3, -1.1);
    g.lineTo(22, 0);
    g.lineTo(1.3, 1.1);
    g.lineTo(0, 14);
    g.lineTo(-1.3, 1.1);
    g.closePath();
    g.fillStyle = white;
    g.fill();
    g.restore();
  }
  const latitudes = Array.from({ length: 21 }, (_, i) => ((i - 10) * PI) / 22);
  const samples = Array.from({ length: 97 }, (_, i) => [cos((i * tau) / 96), sin((i * tau) / 96)]);
  function mesh() {
    const { tilt, roll } = pose,
      cd = cos(tilt),
      sd = sin(tilt),
      cr = cos(roll),
      sr = sin(roll);
    const blip = weights[2],
      a = weights[4] * 0.25;
    const front = new Path2D(),
      back = new Path2D();
    let prev, prevX, prevY;
    function point(x, y, z, first) {
      const b = y * cd - z * sd,
        depth = z * cd + y * sd,
        px = 100 * (x * cr - b * sr),
        py = 100 * (x * sr + b * cr);
      const contour = depth > 0 ? front : back;
      if (first) contour.moveTo(px, py);
      else {
        if (contour !== prev) contour.moveTo(prevX, prevY);
        contour.lineTo(px, py);
      }
      prev = contour;
      prevX = px;
      prevY = py;
    }
    for (const lat of latitudes) {
      const u = cos(lat),
        v = sin(lat);
      for (let j = 0; j <= 96; j++) {
        const p = samples[j];
        point(u * p[0], v, u * p[1], !j);
      }
    }
    for (let k = 0; k < 32; k++) {
      const l = (k * tau) / 32 + spin,
        s = sin(l),
        c = cos(l);
      for (let j = 24; j <= 72; j++) {
        const p = samples[j];
        point(-p[0] * s, p[1], -p[0] * c, j === 24);
      }
    }
    g.save();
    g.beginPath();
    g.arc(0, 0, 100, 0, tau);
    g.fillStyle = rgbGrad(g.createRadialGradient(0, -4, 1, 0, 0, 101), [
      [0, "#010d06"],
      [0.55, "#041609"],
      [0.83, "#062c14"],
      [0.96, "#0c4d24"],
      [1, "#248546"],
    ]);
    g.fill();
    g.clip();
    g.strokeStyle = "#44ed86";
    g.lineWidth = 0.44;
    g.globalAlpha *= 0.15 * (1 - blip);
    g.stroke(back);
    g.restore();
    g.save();
    g.strokeStyle = neon;
    g.lineWidth = 1.8;
    g.globalAlpha *= 0.12 * (1 - blip);
    g.stroke(front);
    g.restore();
    g.save();
    g.strokeStyle = shade(-100, 200, [
      [0, "#e1ffe0"],
      [0.2, "#63ff8d"],
      [0.49, "#20c956"],
      [0.77, "#48fb77"],
      [1, "#93ffac"],
    ]);
    g.lineWidth = 0.62;
    g.globalAlpha *= 0.9 - 0.63 * blip - a;
    g.stroke(front);
    g.restore();
    ring(0, 0, 100, neon, 5, 0.08);
    ring(0, 0, 100, neon, 1.6, 0.51);
    ring(0, 0, 100.25, "#9bffb1", 0.73);
  }
  function guarded(t) {
    if (t < 0.005) return;
    const stop = stopped;
    g.save();
    g.globalAlpha *= t;
    const radius = 105 + 24 * t;
    const col = stop ? fire : neon;
    const cx = cos(0.35 + spin * 0.26),
      sx = sin(0.35 + spin * 0.26);
    function geodesic(i, j) {
      const lat = (i * PI) / 10 - PI / 2,
        lon = ((j + i * 0.5) * tau) / 16 - spin * 0.58;
      const x = cos(lat) * cos(lon),
        y = sin(lat),
        z = cos(lat) * sin(lon);
      return [x * radius, (y * cx - z * sx) * radius, z * cx + y * sx];
    }
    g.save();
    g.rotate(spin * 0.2 - 0.5);
    g.beginPath();
    const junctions = [];
    for (let i = 0; i < 10; i++)
      for (let j = 0; j < 16; j++) {
        const p = geodesic(i, j);
        if (p[2] < 0) continue;
        if (p[2] < 0.55 && (j + i) % 2 === 0) junctions.push(p);
        for (const q of [geodesic(i, j + 1), geodesic(i + 1, j), geodesic(i + 1, j - 1)]) {
          if (q[2] < -0.1) continue;
          g.moveTo(p[0], p[1]);
          g.lineTo(q[0], q[1]);
        }
      }
    pathLine(col, 0.58, 0.55);
    g.fillStyle = col;
    for (const [x, y] of junctions) g.fillRect(x - 1.2, y - 1.2, 2.4, 2.4);
    g.restore();
    ring(0, 0, radius, col, 0.8, 0.92);
    for (let i = 0; i < 6; i++) {
      const start = (i * tau) / 6 + spin * 0.4;
      ring(0, 0, radius + 4, col, 1.8, 0.96, start, start + 0.47);
    }
    g.restore();
  }
  const chromeGreen = [
    [0, "#f5fff0"],
    [0.03, "#c1ffd4"],
    [0.13, "#68ff8c"],
    [0.35, "#26d958"],
    [0.45, "#75fc89"],
    [0.49, "#f2ffcb"],
    [0.502, "#07612a"],
    [0.55, "#119d3d"],
    [0.8, "#53fa6e"],
    [0.96, "#bdffbe"],
    [1, "#30c655"],
  ];
  const silver = [
    [0, "#fffdea"],
    [0.045, "#fdfff8"],
    [0.12, "#b2c2c7"],
    [0.39, "#6e8d96"],
    [0.477, "#e7f9e7"],
    [0.485, "#25494a"],
    [0.517, "#0a1a1e"],
    [0.57, "#4d6c65"],
    [0.73, "#a3bab5"],
    [0.89, "#f7f8e3"],
    [0.948, "#e0e9db"],
    [1, "#75a29b"],
  ];
  function metal(p, w, h, chroma, depth) {
    g.lineJoin = "round";
    g.save();
    for (let i = depth; i >= 1; i--) {
      g.save();
      g.translate(i * 0.13, i);
      g.strokeStyle = "#000602";
      g.lineWidth = i === depth ? 5.8 : 2;
      if (i === depth) g.stroke(p);
      g.fillStyle = i % 2 === 0 ? (chroma ? "#0b6535" : "#426459") : chroma ? "#0d441f" : "#1b3a32";
      g.fill(p, "evenodd");
      g.restore();
    }
    g.lineWidth = 3;
    g.strokeStyle = "#020805";
    g.stroke(p);
    if (chroma) {
      g.save();
      g.shadowColor = "#4dfc7b";
      g.shadowBlur = 10;
      g.strokeStyle = "#66fb91b0";
      g.stroke(p);
      g.restore();
    }
    g.lineWidth = 1.4;
    g.strokeStyle = chroma ? "#92ff9d" : "#fffee7";
    g.stroke(p);
    g.fillStyle = shade(0, h, chroma ? chromeGreen : silver);
    g.fill(p, "evenodd");
    g.clip(p, "evenodd");
    const x = (((((spin * 0.41) % 1.65) + 1.65) % 1.65) - 0.3) * w;
    g.fillStyle = rgbGrad(g.createLinearGradient(x - 18, 0, x + 18, h * 0.07), [
      [0, "#feffee00"],
      [0.5, "#feffeea4"],
      [1, "#feffee00"],
    ]);
    g.fillRect(0, 0, w, h);
    g.fillStyle = "#09241550";
    for (let i = 1; i < h; i += 2.35) g.fillRect(0, i, w, 0.66);
    g.restore();
  }
  const scriptLogo = new Path2D();
  for (const [x, letter] of outlines) scriptLogo.addPath(letter, new DOMMatrix().translate(x, 0));
  function displayMark() {
    const s = 1 - 0.79 * weights[2] - 0.19 * weights[6] - 0.08 * weights[4];
    g.save();
    g.scale(s, s);
    const speed = (1 - weights[2]) * (1 - weights[6]);
    if (speed > 0.01) {
      g.save();
      g.globalAlpha *= speed;
      for (let i = 0; i < 8; i++) {
        const y = -41 + i * 10.5,
          x = -56 - y * 0.235,
          l = [52, 67, 42, 32, 75, 52, 44, 61][i];
        line(x - l, y, x, y, neon, i % 3 ? 1.14 : 2.6, 0.74);
        line(x - l - 8, y, x - l - 5, y, neon, 2.5, 0.69);
      }
      g.restore();
    }
    glow(0, 0, 99, "#29ff63", 0.26);
    g.transform(1, 0, -0.235, 1, 0, 0);
    g.scale(1.26, 1.26);
    g.translate(-66, -44);
    metal(mark, 132, 82, true, 6);
    g.restore();
    gleam(-54 * s, -55 * s, s * 0.78, 0.51 + 0.4 * cos(spin * 4));
    gleam(32 * s, 16 * s, s * 0.54, 0.35 + 0.27 * sin(spin * 3));
  }
  function flight(front) {
    const a = weights[2];
    const R = 156 - 51 * a - 6 * weights[1],
      E = 0.27 + 0.73 * a;
    const tilt = -0.326 * (1 - a) + 0.095 * (weights[3] - weights[4]) + 0.11 * weights[6];
    const ang = theta % tau;
    g.save();
    g.globalAlpha *= 1 - a * 0.48;
    g.rotate(tilt);
    const isNear = sin(ang) >= 0;
    // The back half of the orbit passes behind the solid area of the globe.
    const start = front ? 0 : PI,
      end = start + PI;
    for (let i = 0; i < 3; i++) {
      const r = R - i * (6.5 - a * 3.8),
        b = r * E - i * 1.4 * (1 - a);
      g.beginPath();
      g.ellipse(0, 0, r, b, 0, start, end);
      if (i === 0) {
        beam(neon, 1.17, front ? 0.85 : 0.64);
        pathLine("#dfffc4", 0.57, front ? 0.89 : 0.6);
      } else pathLine(neon, 0.55, (1 - a) * (0.94 - 0.24 * i));
    }
    g.globalAlpha *= 1 - a * (1-sweep);
    for (let i = 0; i < 24; i++) {
      const t = ang - i * 0.021;
      if (sin(t) >= 0 !== front) continue;
      g.beginPath();
      g.ellipse(0, 0, R, R * E, 0, t - 0.022, t + 0.002);
      pathLine(fire, 1.1 + 1.5 * (1 - i / 24), 1 - i / 24);
    }
    if (front === isNear) {
      const x = R * cos(ang),
        y = R * E * sin(ang);
      paintStar(x, y, 5 - a, fire);
    }
    g.restore();
  }
  function beacon() {
    const t = theta % tau;
    if (sin(t) >= 0) return;
    const a = weights[2],
      R = 156 - 51 * a - 6 * weights[1],
      E = 0.27 + 0.73 * a;
    const x = R * cos(t),
      y = R * E * sin(t);
    const intensity = clamp((105 - Math.hypot(x, y)) * 0.09);
    if (intensity <= 0) return;
    g.save();
    g.globalAlpha *= intensity * 0.78;
    g.rotate(-0.326 * (1 - a) + 0.095 * (weights[3] - weights[4]) + 0.11 * weights[6]);
    paintStar(x, y, 3.8, fire);
    g.restore();
  }
  function reticle() {
    const radar = weights[2],
      ack = weights[4],
      net = weights[1],
      q = 1 - weights[0];
    if (q < 0.005) return;
    const col = `rgb(${97+158*ack} ${255-116*ack} ${138-76*ack})`;
    g.save();
    g.globalAlpha *= q;
    const r = 118 - 7 * radar + weights[6] * 21;
    ring(0, 0, r, col, 0.45, 0.43);
    g.beginPath();
    for (let i = 0; i < 120; i++) {
      const t = (i * tau) / 120,
        h = i % 10 === 0 ? 7 : i % 5 === 0 ? 4 : 1.6;
      g.moveTo(cos(t) * (r + 2), sin(t) * (r + 2));
      g.lineTo(cos(t) * (r + 2 + h), sin(t) * (r + 2 + h));
    }
    pathLine(col, 0.75, 0.65);
    for (let i = 0; i < 4; i++) {
      let t = PI * 0.5 * i;
      ring(0, 0, r, col, 1.55, 0.9, t - 0.052, t + 0.052);
    }
    if (ack > 0.01 || net > 0.01) {
      g.save();
      g.rotate(-spin * 0.55);
      for (let i = 0; i < 4; i++) {
        const t = (i * tau) / 4;
        ring(0, 0, r + 13, col, 1.7, (ack + 0.3 * net) * 0.8, t, t + 0.43);
      }
      g.restore();
    }
    if (radar > 0.02) {
      g.globalAlpha *= radar;
      g.font = `bold ${mobile ? 9 : 6.8}px ${"monospace"}`;
      g.textAlign = "center";
      g.textBaseline = "middle";
      g.fillStyle = "#89d999";
      for (let i = 0; i < 4; i++) {
        let angle = (i * PI) / 2 - PI / 2;
        g.fillText((90 * i + "").padStart(3, "0"), cos(angle) * 132, sin(angle) * 129);
      }
    }
    g.restore();
  }
  // Circular phosphor persistence. Keep the contacts independent of the
  // frame rate and stationary as the globe rolls into its polar view.
  function radarShade() {
    const a = weights[2];
    if (a < 0.004) return;
    g.save();
    g.globalAlpha *= a;
    const t = theta % tau;
    g.beginPath();
    g.arc(0, 0, 99.5, 0, tau);
    g.fillStyle = rgbGrad(g.createRadialGradient(0, 0, 12, 0, 0, 100), [
      [0, "#011309f2"], [0.7, "#011208bb"], [0.98, "#01130879"], [1, "#34ff7420"],
    ]);
    g.fill();
    for (let i = 0; i < 12; i++) {
      const u = tau * i / 12;
      line(18*cos(u), 18*sin(u), 99*cos(u), 99*sin(u), neon, 0.48, i%3 ? 0.22 : 0.58);
    }
    for (const r of [36, 56, 76, 95]) {
      ring(0, 0, r, neon, 0.58, 0.43);
      g.beginPath();
      for (let i = 0; i < 72; i++) {
        const u = i*tau/72;
        const h = i%6 ? 0.64 : 2;
        g.moveTo((r-h)*cos(u), (r-h)*sin(u));
        g.lineTo((r+h)*cos(u), (r+h)*sin(u));
      }
      pathLine(neon, 0.62, 0.55);
    }
    if (sweep > 0) {
      g.save();
      g.globalAlpha *= sweep;
      g.rotate(t);
      if (g.createConicGradient) {
        g.fillStyle = rgbGrad(g.createConicGradient(0, 0, 0), [
          [0, "#1eff7800"], [0.65, "#1eff7800"], [0.9, "#28ff8140"],
          [0.98, "#5dff8580"], [1, "#c2ffafc0"],
        ]);
        g.beginPath();
        g.arc(0, 0, 99, 0, tau);
        g.fill();
      }
      for (let i = 1; i < 40; i++) {
        g.rotate(-0.036);
        line(19, 0, 98, 0, neon, 0.44, 0.36*(1-i/40)**2);
      }
      g.rotate(39*0.036);
      g.beginPath();
      g.moveTo(16, 0);
      g.lineTo(101, 0);
      beam("#e1ffca", 0.98);
      glow(96, 0, 11, neon, 0.55);
      ring(0, 0, 111, fire, 1.6, 1, -0.17, 0);
      line(108, 0, 119, 0, fire, 1.45);
      g.restore();
    }
    // These represent stored records only. No synthetic finds or distances.
    for (let i = 0; i < Math.min(count, 24); i++) {
      const bearing = 2.4 * i - 0.7;
      const r = 35 + ((i * 37 + 19) % 51);
      const age = ((t - bearing) % tau + tau) % tau;
      const hot = sweep * Math.exp(-age * 2.8);
      g.save();
      g.translate(r * cos(bearing), r * sin(bearing));
      if (age < 1.65 && sweep > 0) {
        const p = age / 1.65;
        ring(0, 0, 4 + 13*(1-(1-p)**2), neon, 0.87, sweep*(1-p)**2);
        ring(0, 0, 3 + p*10, white, 0.45, hot);
        gleam(0, 0, 0.62, hot);
      }
      glow(0, 0, 9 + 8*hot, neon, 0.32+0.5*hot);
      ring(0, 0, 4.5, neon, 0.63, 0.77);
      ring(0, 0, 1.1, white, 2.2, 0.9);
      g.restore();
    }
    g.beginPath();
    g.arc(0, 0, 21, 0, tau);
    g.fillStyle = "#010d06";
    g.fill();
    ring(0, 0, 21, neon, 0.5, 0.66);
    for (let i=0; i<4; i++) {
      const u = PI/2*i;
      ring(0, 0, 23, neon, 1.15, 0.94, u-0.29, u+0.29);
    }
    g.restore();
  }
  function equalizer() {
    const amount = weights[5];
    if (amount < 0.003) return;
    g.save();
    g.globalAlpha *= amount;
    // Wire the waveform into the same span as the history projection.
    for (let i = -60; i <= 60; i++) {
      const k = i * 3.23,
        v = sin(i * 0.28 + spin * 8),
        h = 4 + abs(cos(i * 0.77 - spin * 4) * v) * 38;
      line(k, -h, k, h, neon, 1.35, 0.62);
    }
    g.restore();
  }
  return function render(frame) {
    ({ theta, spin, weights, stopped, sweep, count, mobile } = frame);
    const { day, pulse } = frame;
    const blend = (values) => values.reduce((sum, v, i) => sum + v * weights[i], 0);
    pose = {
      tilt: blend([0.287, -0.31, PI / 2, 0.045, -0.425, -0.01, 0.404]),
      roll: blend([-0.34, 0.12, 0, 0.45, -0.29, 0.15, -0.25]) - 0.11 * pulse,
    };
    const size = g.canvas.width;
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, size, size);
    g.translate(size / 2, size / 2);
    g.scale(size / 400, size / 400);
    glow(0, 0, 150, "#21fb6c", 0.36);
    if (pulse > 0) ring(0, 0, 104 + 34 * pulse, neon, 0.9, pulse * 0.46);
    equalizer();
    reticle();
    flight(false);
    mesh();
    radarShade();
    displayMark();
    guarded(weights[6]);
    flight(true);
    beacon();
    if (weights[0] > 0.001) {
      g.save();
      g.globalAlpha = smooth(weights[0]);
      g.translate(0, 128);
      g.scale(0.515, 0.515);
      g.transform(1, 0, -0.22, 1, 0, 0);
      g.translate(-328, 0);
      metal(scriptLogo, 670, 60, false, 5);
      gleam(585, 0, 1.38, 0.72 + 0.25 * cos(spin * 4));
      g.restore();
      g.globalAlpha = weights[0];
      g.font = "bold 10px Arial,sans-serif";
      g.textAlign = "center";
      g.fillStyle = day ? "#074927" : "#dae7da";
      [..."HOME NETWORK SYSTEMS"].forEach((l, i) => g.fillText(l, (i - 9.5) * 10, 183));
      g.globalAlpha = 1;
    }
  };
}
