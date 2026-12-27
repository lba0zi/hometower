#version 300 es
precision highp float;
uniform sampler2D cloud;
uniform vec2 size;
uniform float horizon, clock, daylight, base, width, lightX;
out vec4 color;
float n(vec2 p){return textureLod(cloud,(p+.5)/256.,0.).r;}
float fb(vec2 p){
 mat2 m=mat2(1.61,1.23,-1.23,1.61);
 float a=.51*n(p); p=m*p;
 a+=.263*n(p);p=m*p;
 a+=.139*n(p);p=m*p;
 return a+.088*n(p);
}
float ridge(vec2 p,float size){
 return (fb(p)*.75+n(p*9.)*.03+.1)*size;
}
// Project a moving height field into screen space. Wave slopes drive reflection.
float water(vec2 p){
 float t=clock*.42;
 vec2 v=vec2(.48,.86)*t;
 mat2 m=mat2(1.685,.745,-.997,1.876);
 p.y+=.24*sin(p.x*.68+t)+.12*sin(p.x-t*.7);
 float a=n(p-v);
 p=m*p;
 a+=n(p+v*.89)*.56;
 p=m*p;
 a+=n(p-v*1.3)*.32;
 p=m*p;
 a+=n(p+v*.9)*.14;
 return a;
}
void main(){
 vec2 uv=vec2(gl_FragCoord.x/size.x,1.-gl_FragCoord.y/size.y);
 float ratio=size.x/size.y, x=(uv.x-.5)*ratio,y=uv.y-horizon;
 float t=clock,d=daylight;
 float nx=abs(x);
 vec2 p=vec2(x*3.,y*6.);
 float a=fb(p+vec2(t*.028,3.1));
 float b=fb(p*1.75+vec2(-t*.047,a*2.)+6.84);
 float w=fb(vec2(x*5.,y*19.)+vec2(-t*.062,1.2)+2.55*b);
 float rim=exp(-abs(y+.024)*4.9);
 float haze=smoothstep(.13,.94,(a+b)*.5+.22*rim);
 vec3 zenith=mix(vec3(.009,.012,.065),vec3(.43,.62,.76),d);
 vec3 glow=mix(vec3(.07,.18,.46),vec3(.998,.9,.733),d);
 vec3 sky=mix(zenith,glow,rim*(.49+.36*haze+.28*w));
 sky+=mix(vec3(.18,.13,.37),vec3(.47,.39,.35),d)*smoothstep(.24,.86,b*.62+a*.36+w*.2)*rim;
 sky+=mix(vec3(.018,.052,.122),vec3(.12,.11,.09),d)*exp(-nx*2.1);
 for(int i=0;i<3;i++){
   float f=float(i);
   float k=nx+.07*cos(x*5.+f*2.);
   float shape=ridge(vec2(x*(3.57+f*1.57),f*4.2+2.45),.29-f*.052);
   float terrain=shape*smoothstep(.12+f*.23,1.46,k);
   float h=y+terrain-.014*f;
   vec3 rock=mix(vec3(.031,.049,.179),vec3(.242,.364,.48),d)*(.97-f*.22);
   sky=mix(sky,rock,smoothstep(-.002,.002,h)*(.75-.48*exp(-abs(y)*17.)));
 }
 vec3 fog=mix(vec3(.174,.265,.57),vec3(.977,.949,.886),d);
 float mist=exp(-pow(abs(y)*9.,1.65))*(.36+.45*w);
 sky=mix(sky,fog,mist);
 vec3 rgb=sky;
 if(y>0.){
   float z=.356/(y+.026);
   vec2 pos=vec2(x*z*7.,z*4.9);
   float eps=.015+min(.24,z*.018);
   float H=water(pos);
   float ax=(H-water(pos+vec2(eps,0.)))/eps;
   float ay=(H-water(pos+vec2(0.,eps)))/eps;
   float fac=smoothstep(.0,.24,y);
   float f=clamp(.5+ay*.39+ax*.10,0.,1.);
   float small=n(pos*vec2(15.,24.)+t*.73);
   float glitter=pow(f,7.)*(.36+small);
   float shimmer=exp(-abs(x+.035*ax*fac)*4.);
   vec3 deep=mix(vec3(.008,.016,.075),vec3(.123,.307,.44),d);
   vec3 surface=mix(vec3(.044,.22,.44),vec3(.94,.93,.812),d);
   float waterline=exp(-y*7.);
   rgb=mix(deep,surface,.15*waterline+f*(.40+.32*waterline)*(1.-.52*fac));
   rgb+=mix(vec3(.01,.64,1.),vec3(1.,.93,.8),d)*(glitter*(.064+.58*shimmer)+pow(f,3.)*shimmer*.25);
   float r=(uv.y-base)/width;
   float dx=(x+.024*ax*fac)/width;
   float dr=length(vec2(dx,r*4.8));
   rgb=mix(rgb,deep*.51,(1.-smoothstep(.09,.56,abs(dx)))*exp(-abs(r)*3.)*.91);
   float foam=exp(-abs(dr-.304-.08*(H-.8))*24.)*(.65*pow(f,2.)+.34*small);
   rgb+=foam*surface;
   float spill=(1.-smoothstep(.035,.46,abs(dx+ax*.08)))*exp(-abs(r)*4.)*.88;
   rgb+=vec3(.31,.74,1.)*spill*(.025+glitter)*(.85-.55*d);
   rgb+=vec3(1.,.49,.22)*exp(-abs(dx+.074+ax*.12)*19.)*glitter*.82;
   rgb=mix(rgb,sky,exp(-y*(12.+w*6.))*.98);
   rgb+=mix(vec3(.054,.16,.46),vec3(.38,.42,.46),d)*exp(-abs(y)*6.)*smoothstep(.43,.81,w);
   // A projected vanishing grid breaks into fragments on the wave crests.
   vec2 grid=vec2(x*z*2.6,z*2.2);
   vec2 dgrid=abs(fract(grid-.5)-.5)/max(fwidth(grid),vec2(.002));
   float lines=1.-min(min(dgrid.x,dgrid.y),1.);
   rgb+=mix(vec3(.0,.78,1.),vec3(.82,.12,1.),smoothstep(-.5,.5,x))*lines*(.12+.21*f)*fac*(1.-d*.75);
   rgb+=vec3(.24,.66,1.)*exp(-abs(x-lightX)*12.)*(.06+.26*glitter)*fac;
 }
 // Twin colours refract in the same travelling wave field as the surface.
 float aurora=exp(-abs(y)*6.)*(.4+.6*w);
 float side=smoothstep(-.44,.48,x);
 vec3 neon=mix(vec3(0.,.51,.83),vec3(.69,.012,.65),side);
 rgb+=neon*aurora*(.17+.79*abs(x))*(1.-d);
 rgb+=vec3(.13,.021,.32)*exp(-abs(x-.05)*3.-abs(y+.18)*6.)*(1.-d);
 float vig=1.-.60*smoothstep(.15,.84,abs(uv.x-.5))-.26*smoothstep(.08,.49,abs(uv.y-.54));
 rgb*=mix(vig,1.,d);
 float grain=n(gl_FragCoord.xy)-.5;
 color=vec4(rgb+.024*grain,1.);
}