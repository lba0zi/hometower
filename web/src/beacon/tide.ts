import vertex from "./sea.vert?raw";
import fragment from "./sea.frag?raw";

export interface Tide {
  draw(
    time: number,
    day: boolean,
    horizon: number,
    base: number,
    extent: number,
    target: number,
    cssWidth: number,
    cssHeight: number,
  ): void;
  dispose(): void;
}

// Every sea sample is a point sprite. Leave unsampled pixels transparent
// so the same sky and mist are visible between wave crests.
export function startTide(canvas: HTMLCanvasElement): Tide | undefined {
  const gl = canvas.getContext("webgl2", {
    alpha: true,
    depth: false,
    antialias: false,
    powerPreference: "low-power",
  });
  if (!gl) return;
  const program = gl.createProgram();
  if (!program) return;
  for (const [kind, source] of [
    [gl.VERTEX_SHADER, vertex],
    [gl.FRAGMENT_SHADER, fragment],
  ] as const) {
    const shader = gl.createShader(kind);
    if (!shader) {
      gl.deleteProgram(program);
      return;
    }
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    gl.attachShader(program, shader);
    gl.deleteShader(shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    gl.deleteProgram(program);
    return;
  }
  gl.useProgram(program);
  gl.enable(gl.BLEND);
  gl.clearColor(0, 0, 0, 0);
  const loc = (s: string) => gl.getUniformLocation(program, s);
  const size = loc("size"),
    hz = loc("horizon"),
    columns = loc("columns"),
    rows = loc("rows"),
    ratio = loc("ratio"),
    clock = loc("clock"),
    day = loc("daylight"),
    base = loc("base"),
    width = loc("width"),
    lx = loc("lightX");
  return {
    draw(t, sun, h, b, w, x, cssWidth, cssHeight) {
      gl.viewport(0, 0, canvas.width, canvas.height);
      const n = Math.ceil(cssWidth / 2.66),
        m = Math.max(42, Math.ceil(cssHeight / 5.85));
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.blendFuncSeparate(gl.ONE, sun ? gl.ONE_MINUS_SRC_ALPHA : gl.ONE, gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
      gl.uniform2f(size, cssWidth, cssHeight);
      gl.uniform1f(ratio, canvas.width / cssWidth);
      gl.uniform1i(columns, n);
      gl.uniform1i(rows, m);
      gl.uniform1f(clock, t);
      gl.uniform1f(day, +sun);
      gl.uniform1f(hz, h);
      gl.uniform1f(base, b);
      gl.uniform1f(width, w);
      gl.uniform1f(lx, x);
      gl.drawArrays(gl.POINTS, 0, n * Math.ceil(m * 1.18));
    },
    dispose() {
      gl.deleteProgram(program);
    },
  };
}
