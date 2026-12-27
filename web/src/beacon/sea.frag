#version 300 es
precision highp float;
in vec4 radiance;
in float diameter;
out vec4 color;
void main() {
  float r=length(gl_PointCoord-.5)*diameter;
  float core=diameter*.26;
  float coverage=1.-smoothstep(max(.0,core-.52),core+.52,r);
  float a=radiance.a*coverage;
  color=vec4(radiance.rgb*a,a);
}
