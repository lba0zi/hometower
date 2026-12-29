import { useEffect, useRef, useState } from "react";
import { fetchLocalDevices, fetchResources, type ResourceHistory, type ResourcePoint } from "../api";
import { useLang, useT } from "../i18n";
import type { InspectionCard, InspectionView } from "../types";
import "./resources.css";

const hours = { "1h": 1, "24h": 24, "7d": 168, "30d": 720 };
type Span = keyof typeof hours;
const spans = Object.keys(hours) as Span[];

export default function ResourceChart({ id, view }: { id: string; view: InspectionView | InspectionCard }) {
  const t = useT();
  const inline = !("settings" in view);
  const cadence = inline ? view : view.settings;
  const revision = inline ? Math.max(view.system?.sampledAtUnixMs ?? 0, view.disk?.sampledAtUnixMs ?? 0) : view.lastAttempt;
  const [preset,setSpan] = useState<Span>(inline ? "1h" : "24h");
  const [from, setFrom] = useState("");
  const [until, setUntil] = useState("");
  const start = Math.floor(Date.parse(from)/60000);
  const finish = Math.floor(Date.parse(until)/60000);
  const now = Math.floor(Date.now()/60000);
  const custom = Boolean(from && until && start < finish && finish <= now && start >= now-43200);
  const span = custom ? start+"-"+finish : preset;
  const duration = custom ? (finish-start)*60000 : hours[preset]*3600000;
  const [comparison,compare] = useState("");
  const [choices,list] = useState<{id:string;label:string;card:InspectionCard}[]>([]);
  const [failed,fail]=useState(false);
  async function getChoices(){
    fail(false);
    try {
      list((await fetchLocalDevices()).filter(d=>d.id!==id && d.inspectionCard && !d.inspectionCard.stopped)
        .map(d=>({id:d.id,label:d.alias||d.code,card:d.inspectionCard!})));
    }catch{fail(true)}
  }
  useEffect(()=>{
    if(!inline) void getChoices();
  },[id,inline]);
  const [expanded,expand] = useState(false);
  const root = useRef<HTMLElement>(null);
  function resize(next: boolean) {
    expand(next);
    window.requestAnimationFrame(() => root.current?.scrollIntoView?.({block:"nearest"}));
  }
  const [selected,select] = useState("cpu");
  const [result,save] = useState<{span: string; id:string; data?:ResourceHistory; compare?:ResourceHistory; other:string}>();
  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const data = await fetchResources(id,span);
        if (!active) return;
        const other=comparison ? await fetchResources(comparison,span).catch(()=>undefined) : undefined;
        if (active) save({span,id,data,compare:other,other:comparison});
      } catch { if (active) save({span,id,other:comparison}); }
    };
    void load();
    const timer = window.setInterval(() => { if (!document.hidden) void load(); },60000);
    return () => { active=false; clearInterval(timer); };
  },[id,span,comparison,revision,view.running]);
  const labels:Record<string,string> = {
    cpu:"CPU",load:t("history.load"),memory:t("readout.memory"),used:t("history.used"),free:t("history.free"),
    read:t("m2.read"),write:t("m2.write"),temp:t("readout.temp"),tx:t("history.tx"),rx:t("history.rx"),
  };
  const data = result?.span===span && result.id===id ? result.data : undefined;
  const series = data?.series ?? {};
  const keys = [...Object.keys(labels).filter(k=>series[k]?.length),...Object.keys(series).filter(k=>k.startsWith("disk:")).sort()];
  const metric = keys.includes(selected) ? selected : keys[0] ?? "";
  const unit = metric==="load" ? "" : metric==="temp" ? "°C" : ["used","free"].includes(metric) ? "MiB" : ["rx","tx","read","write"].includes(metric) ? "KiB/s" : "%";
  const interval = metric?.startsWith("disk:") ? cadence.diskSeconds : cadence.systemSeconds;
  const other = data && comparison && result?.other===comparison ? result.compare : undefined;
  const compared = other?.series[metric];
  const choice=choices.find(c=>c.id===comparison);
  const otherInterval=metric.startsWith("disk:") ? choice?.card.diskSeconds : choice?.card.systemSeconds;
  const scale = Math.max(1,...(series[metric]??[]).map(v=>v.max),...(compared??[]).map(v=>v.max));
  function download() {
    const url = URL.createObjectURL(new Blob([JSON.stringify({start:(data?.end??0)-duration,history:data,comparison:other},null,2)],{type:"application/json"}));
    const link=document.createElement("a");
    link.href=url;
    link.download="HomeTower-history-"+data?.end+".json";
    link.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  return <section ref={root} className="wizard-block resource-scope" data-expanded={expanded}
    onKeyDown={e => {
      if (expanded && e.key==="Escape") {
        e.stopPropagation();
        resize(false);
      }
    }}>
    <div className="rs-head"><h3>{t("history.title")}</h3>
      {inline && <button type="button" className="rs-zoom" aria-expanded={expanded} onClick={()=>resize(!expanded)}>
        <span aria-hidden="true">{expanded ? "↙" : "↗"}</span> {expanded ? t("history.shrink") : t("history.expand")}
      </button>}
    </div>
    <div className="rs-head rs-range">
      <div>{spans.map(s=><button type="button" key={s} aria-pressed={s===span} onClick={()=>{setFrom("");setUntil("");setSpan(s)}}>
        {parseInt(s)}{s.endsWith("h") ? t("history.h") : t("history.d")}
      </button>)}</div>
    </div>
    {!inline && <div className="rs-window">
      <label>{t("m2.from")}<input className="input" type="datetime-local" value={from} onChange={e=>setFrom(e.target.value)}/></label>
      <label>{t("m2.until")}<input className="input" type="datetime-local" value={until} onChange={e=>setUntil(e.target.value)}/></label>
      <label>{t("m2.compare")}<select value={comparison} onFocus={()=>{if(failed)void getChoices()}} onChange={e=>compare(e.target.value)}>
        <option value="">—</option>
        {choices.map(d=><option key={d.id} value={d.id}>{d.label}</option>)}
      </select></label>
      <button className="btn btn-sm" type="button" disabled={!data||!metric||Boolean((from||until)&&!custom)} onClick={download}>{t("m2.export")}</button>
      {from && until && !custom && <span role="alert">{t("history.error")} · 30 {t("history.d")}</span>}
      {failed && <span role="alert">{t("history.error")}</span>}
    </div>}
    {view.historyFailed && <p role="alert">{t("history.error")}</p>}
    {data && metric ? <>
      {inline ? <div className="rs-metrics" role="group" aria-label={t("history.title")}>
        {keys.map(k=><button key={k} type="button" aria-pressed={k===metric} onClick={()=>select(k)}>
          {labels[k] ?? t("readout.disk")+" · "+k.slice(5)}
        </button>)}
      </div> : <select aria-label={t("history.title")} value={metric} onChange={e=>select(e.target.value)}>
        {keys.map(k=><option key={k} value={k}>{labels[k] ?? t("readout.disk")+" · "+k.slice(5)}</option>)}
      </select>}
      <Trace key={metric+span} points={series[metric]!} end={data.end} duration={duration} scale={scale}
        gap={Math.max(data.step, (interval||1800)*1000)*2.5} unit={unit}/>
      {comparison && <>
        <strong>{t("m2.compare")} · {choice?.label}</strong>
        {compared?.length && other ? <Trace key={metric+span+comparison} points={compared} end={other.end} duration={duration} scale={scale} gap={Math.max(other.step,(otherInterval||1800)*1000)*2.5} unit={unit} />
          : <p role="status">{result?.other!==comparison?t("common.loading"):other?t("history.empty"):t("history.error")}</p>}
      </>}
    </> : <p role="status">{result?.span!==span ? t("common.loading") : data ? t("history.empty") : t("history.error")}</p>}
  </section>;
}

function Trace({points,end,duration,gap,unit,scale}:{scale:number;points:ResourcePoint[];end:number;duration:number;gap:number;unit:string}) {
  const t=useT(), lang=useLang();
  const [cursor,setCursor]=useState<number>();
  const latest=points[points.length-1];
  if(!latest)return null;
  const p=points[cursor??-1]??latest;
  const start=end-duration;
  const low=Math.min(...points.map(v=>v.min)), high=Math.max(...points.map(v=>v.max));
  const count=points.reduce((n,v)=>n+v.count,0);
  const avg=points.reduce((n,v)=>n+v.mean*v.count,0)/count;
  const floor=Math.min(0,low),ceil=unit==="%"?100:Math.max(1,scale*1.1);
  const x=(v:ResourcePoint)=>8+584*(v.at-start)/duration;
  const y=(v:number)=>150-140*(v-floor)/(ceil-floor);
  const fmt=(v:number)=>v.toLocaleString(lang,{maximumFractionDigits:2})+" "+unit;
  const stamp=(ms:number)=>new Date(ms).toLocaleString(lang,{month:"numeric",day:"numeric",hour:"2-digit",minute:"2-digit"});
  const path=points.map((v,i)=>(i && v.at-points[i-1]!.at<=gap?"L":"M")+x(v)+" "+y(v.mean)).join(" ");
  const info=stamp(p.at)+" · "+t("history.avg")+" "+fmt(p.mean)+" · "+t("history.max")+" "+fmt(p.max);
  return <>
    <div className="rs-stats">{([["last",latest.last],["avg",avg],["min",low],["max",high]] as const).map(([key,val])=>
      <span key={key}>{t(`history.${key}`)}<strong>{fmt(val)}</strong></span>)}</div>
    <div className="rs-chassis">
    <div className="rs-screen" role="slider" tabIndex={0} aria-label={t("history.title")} aria-valuemin={1}
      aria-valuemax={points.length} aria-valuenow={points.indexOf(p)+1} aria-valuetext={info}
      onKeyDown={e=>{
        const idx=points.indexOf(p);
        const next=({ArrowLeft:idx-1,ArrowRight:idx+1,ArrowDown:idx-1,ArrowUp:idx+1,Home:0,End:points.length-1} as Record<string,number>)[e.key];
        if(next!==undefined){e.preventDefault();setCursor(Math.min(points.length-1,Math.max(0,next)));}
      }}
      onPointerDown={e=>{e.currentTarget.focus();}}
      onPointerMove={e=>{
        const rect=e.currentTarget.getBoundingClientRect(), pos=(e.clientX-rect.left)*600/rect.width;
        setCursor(points.reduce((i,v,j)=>Math.abs(x(v)-pos)<Math.abs(x(points[i]!)-pos)?j:i,0));
      }} onPointerLeave={()=>setCursor(undefined)}>
      <svg viewBox="0 0 600 160" preserveAspectRatio="none" aria-hidden="true">
        <path className="rs-scale" d="M0 80H600M300 0V160" stroke="#83ffb1" opacity=".32" strokeWidth=".8"/>
        <path className="rs-scale" d="M0 80H600M300 0V160" stroke="#91ffbd" opacity=".58" strokeWidth="6" strokeDasharray="1 9"/>
        <path className="rs-base" d={path} fill="none" stroke="currentColor" strokeWidth="2" vectorEffect="non-scaling-stroke"/>
        {points.map(v=><g key={v.at}>
          <line x1={x(v)} x2={x(v)} y1={y(v.min)} y2={y(v.max)} stroke="currentColor" opacity=".55"/>
          <circle cx={x(v)} cy={y(v.mean)} r={points.length>20 ? "1.3" : "2.2"} fill="currentColor"/>
        </g>)}
        <path d={`M${x(p)} 0v160`} stroke="#ffb261" strokeDasharray="4 3"/>
        <circle cx={x(p)} cy={y(p.mean)} r="4" fill="#ffae52" stroke="#fff1ad"/>
      </svg>
      {["wake","beam"].map(layer=><svg key={layer} className={"rs-phosphor rs-"+layer} viewBox="0 0 600 160" preserveAspectRatio="none" aria-hidden="true">
        <path d={path} fill="none" stroke="currentColor" strokeWidth={layer==="beam"?4:3} vectorEffect="non-scaling-stroke"/>
        {points.length<2 && <circle cx={x(p)} cy={y(p.mean)} r="4" fill="currentColor"/>}
      </svg>)}
      <span>{fmt(ceil)}</span>
      <span className="rs-tip" style={{left:Math.min(84,Math.max(16,x(p)/6))+"%"}}>{fmt(p.mean)}</span>
    </div>
    </div>
    <div className="rs-time"><span>{stamp(start)}</span><span>{stamp(end)}</span></div>
    <output>{info}</output>
    <small>{t("history.count")} {count} · {t("history.help")}</small>
  </>;
}
