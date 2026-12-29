import { useRef, useState } from "react";
import type { OnboardDevice } from "../types";
import { useT } from "../i18n";
import { maintainSSH } from "../api";

export function CredentialMaintenance({ device:d, busy, act }: {
  device:OnboardDevice;busy:boolean;act:(work:()=>Promise<unknown>)=>Promise<void>;
}) {
  const t=useT();
  const [mode,setMode]=useState<""|"address"|"password">("");
  const [address,setAddress]=useState(d.address);
  const [port,setPort]=useState(String(d.port));
  const secret=useRef<HTMLInputElement>(null);
  const [saved,setSaved]=useState(false);
  const [verified,setVerified]=useState(false);
  if(d.protocol!=="ssh"||d.adoption!=="managed"||d.paused||!d.hostKeyFingerprint||!d.publicKey||d.credentialStatus!=="stored")return null;
  const change=(next:typeof mode)=>{
    if(secret.current)secret.current.value="";
    setMode(next);
    setVerified(false);
    setSaved(false);
  };
  const invalid=mode==="address"&&(!address.trim()||!/^\d{1,5}$/.test(port)||+port<1||+port>65535||
    (address.trim()===d.address&&+port===d.port));
  return <div className="field">
    {!mode?<div className="btn-row">
      <button type="button" className="btn btn-sm" disabled={busy} onClick={()=>change("address")}>{t("m1.rebind")}</button>
      {d.username==="root"&&<button type="button" className="btn btn-sm" disabled={busy} onClick={()=>change("password")}>{t("m1.password")}</button>}
    </div>:<>
      <code>{d.username}@{d.address} · {d.port} · {d.hostKeyFingerprint}</code>
      {mode==="address"?<>
        <label>{t("reg.address")}<input disabled={busy} className="input" value={address} onChange={e=>{setAddress(e.target.value);setVerified(false);}} /></label>
        <label>{t("reg.port")}<input disabled={busy} className="input" value={port} onChange={e=>{setPort(e.target.value);setVerified(false);}} /></label>
      </>:<label>{t("wiz.password.input")}<input disabled={busy} className="input" type="password" autoComplete="off" maxLength={1024} ref={secret}
          onChange={()=>setVerified(false)} /></label>}
      <label className="notice warn"><input type="checkbox" disabled={busy} checked={verified}
        onChange={e=>setVerified(e.target.checked)} /> {t(mode==="address"?"m1.rebindHint":"m1.passwordHint")}</label>
      <div className="btn-row">
        <button type="button" className="btn" disabled={busy} onClick={()=>change("")}>{t("common.cancel")}</button>
        <button type="button" disabled={busy||!verified||invalid} className="btn btn-primary" onClick={()=>{
          const password=secret.current?.value??"";
          if(mode==="password"&&!password){secret.current?.focus();return;}
          const update=mode==="password"?{password}:{nextAddress:address.trim(),nextPort:+port};
          change("");
          void act(async()=>{const result=await maintainSSH(d,update); setSaved(result.verified);}).catch(()=>{});
        }}>{t("ld.verify")} · {t("inspect.save")}</button>
      </div>
    </>}
    {saved&&<span role="status" className="chip ok">✓ {t("inspect.save")}</span>}
  </div>;
}
