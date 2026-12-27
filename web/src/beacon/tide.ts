import fragment from "./sea.frag?raw";

export interface Tide {
  draw(time: number, day: boolean, horizon: number, base: number, extent: number, target: number): void;
  dispose(): void;
}

const vertex = `#version 300 es
void main() {
  vec2 v = vec2(ivec2(gl_VertexID & 1, gl_VertexID >> 1));
  gl_Position = vec4(v * 4.0 - 1.0, 0., 1.);
}`;

// No network textures. One repeatable noise plane supplies the sky and slopes.
export function startTide(canvas: HTMLCanvasElement): Tide | undefined {
  const gl = canvas.getContext("webgl2", {
    alpha: false,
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
  const texture = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, texture);
  const buf = new Uint8Array(256 * 256);
  let seed = 856;
  for (let i = 0; i < buf.length; i++) {
    seed = (seed * 16807) % 2147483647;
    buf[i] = seed % 256;
  }
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, 256, 256, 0, gl.RED, gl.UNSIGNED_BYTE, buf);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
  const loc = (s: string) => gl.getUniformLocation(program, s);
  const size = loc("size"),
    hz = loc("horizon"),
    clock = loc("clock"),
    day = loc("daylight"),
    base = loc("base"),
    width = loc("width"),
    lx = loc("lightX");
  return {
    draw(t, sun, h, b, w, x) {
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.uniform2f(size, canvas.width, canvas.height);
      gl.uniform1f(clock, t);
      gl.uniform1f(day, +sun);
      gl.uniform1f(hz, h);
      gl.uniform1f(base, b);
      gl.uniform1f(width, w);
      gl.uniform1f(lx, x);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    },
    dispose() {
      gl.deleteTexture(texture);
      gl.deleteProgram(program);
    },
  };
}
