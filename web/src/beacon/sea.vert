#version 300 es
precision highp float;
uniform vec2 size;
uniform float ratio, clock, daylight, horizon, base, width, lightX;
uniform int columns, rows;
out vec4 radiance;
out float diameter;


// Sample the sea as a perspective lattice. A column is a receding ray;
// crests move through the samples, leaving visible dark water between rows.
void main() {
  int row = gl_VertexID / columns;
  int column = gl_VertexID - row * columns;
  float t = clock;
  float u = float(row)/float(rows);
  float d = u*(.45+.55*u);
  float pitch = (size.x/float(columns)) * (1.+1.64*u);
  float x = (float(column)-.5*float(columns))*pitch/size.y;
  if(abs(x)>.5*size.x/size.y+.025) {
    gl_Position=vec4(2.,2.,0.,1.);
    gl_PointSize=1.;
    radiance=vec4(0.);
    diameter=1.;
    return;
  }
  float reach = max(.34, min(1.,.58*size.x/size.y));
  float side = x / reach;
  float bank = smoothstep(.05,.84,abs(side));
  float z = 5.3/(1.+1.64*u);
  float along=x*z;
  float swell = sin(along*1.97+z*3.30-.57*t);
  float crossSea = cos(along*3.19-z*4.09-.80*t+.63*swell);
  float chop = sin(along*7.34+z*7.03-.97*t+.56*crossSea);
  float crest = .55*swell+.31*crossSea+.14*chop;
  float y = horizon+d*.485;
  float roll = mix(.012,.079,bank)*(.34+.94*u);
  y -= roll*(crest+.29*crest*crest);

  // A low wave travelling out from the virtual projector. Its reflected
  // light is interrupted by individual troughs instead of a solid mirror.
  float r = length(vec2(x,(y-base)*4.7))/width;
  float wake = sin(47.*r-3.2*t);
  y += .005*wake*exp(-3.2*r);
  float glitter = .5+.5*sin(float(column)*33.95+float(row)*7.91+chop*1.2+t);
  float peak = smoothstep(-.40,.94,crest);
  float light = .18+.42*peak+.16*glitter;
  float fade = smoothstep(-.06,.14,u);
  float center = smoothstep(.13,.385,abs(x)/width);
  float rowGlow = mod(float(row),7.)<.5?1.:.54;
  float alpha = light*rowGlow*fade*mix(.064,1.,center);
  alpha += .12*peak*glitter*center;
  float ripple = exp(-abs(r-.31)*23.)*(.34+.24*wake);
  float reflection = exp(-abs(x+.038*crossSea)*15.)*smoothstep(base-.018,base+.06,y);
  if(lightX>-4.) {
    alpha += (.24+.27*glitter)*ripple + reflection*(.36+.53*glitter);
    alpha += .17*glitter*peak*exp(-abs(x-lightX)*12.);
  }
  float mixSide = smoothstep(-.4,1.,side+.12*swell);
  vec3 aqua = mix(vec3(.04,.80,1.),vec3(.00,.31,.61),daylight);
  vec3 lilac = mix(vec3(.65,.24,1.),vec3(.34,.10,.60),daylight);
  vec3 tint = mix(aqua,lilac,mixSide);
  vec3 edge = mix(aqua,vec3(1.,.20,.60),smoothstep(.21,.89,side));
  tint=mix(tint,edge,.69*peak);
  tint=mix(tint,aqua,clamp(ripple+reflection,0.,1.));
  tint+=vec3(.27,.19,.14)*peak*peak*(1.-daylight);
  float dotSize = 1.15 + u*.83 + .36*peak;
  diameter=max(2.,dotSize*ratio*1.7);
  gl_PointSize=diameter;
  gl_Position=vec4(2.*x*size.y/size.x,1.-2.*y,0.,1.);
  radiance=vec4(tint,min(.89,alpha*(1.-.20*daylight)));
}
