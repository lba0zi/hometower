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
export const SIGNAL_HOME = -0.39;
function point(theta: number, offset = 0) {
  return ((155 + offset) * Math.cos(theta)).toFixed(2) + " " + ((36 + offset) * Math.sin(theta)).toFixed(2);
}
export function satellite(theta: number) {
  return "translate(" + point(theta) + ")";
}

// The head and both afterimages share an angular coordinate. A second
// elliptical arc sits just outside the first and converges on the head.
export function tail(theta: number, outer = false) {
  const r = outer ? 4 : 0;
  const start = theta + (outer ? 1.14 : 1.37);
  return "M" + point(start, r) + "A" + (155 + r) + " " + (36 + r) + " 0 0 0 " + point(theta, r);
}
