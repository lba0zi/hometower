import { useEffect, useRef } from "react";
import { useT } from "../i18n";
import { draw, type SignalState } from "./serviceArt";

const kinds = [
  ["SSH", "ssh", "sshd", "dropbear"],
  ["DNS", "dnsmasq", "named", "unbound", "bind9", "adguardhome", "systemd-resolved"],
  ["NET", "network", "networking", "networkmanager", "systemd-networkd", "netifd", "wpa_supplicant", "iwd"],
  ["CTR", "docker", "containerd", "podman", "dockerd", "kubelet"],
  ["WEB", "nginx", "apache2", "httpd", "caddy", "uhttpd", "lighttpd"],
  ["NAS", "smb", "smbd", "samba", "samba4", "nfs-server", "nfs-kernel-server", "ksmbd"],
  ["NTP", "ntp", "ntpd", "chrony", "chronyd", "systemd-timesyncd", "sysntpd"],
  ["SYS", "cron", "crond", "atd"],
];
export function serviceKind(name: string) {
  const base = name
    .toLowerCase()
    .replace(/\.service$/, "")
    .replace(/@.*$/, "");
  const index = kinds.findIndex((row) => row.slice(1).includes(base));
  return index < 0 ? 8 : index;
}
export function serviceState(state?: string): SignalState {
  switch (state) {
    case "active":
      return 0;
    case "inactive":
      return 1;
    case "failed":
      return 2;
    case "activating":
    case "deactivating":
    case "reloading":
      return 3;
    default:
      return 4;
  }
}
export const statusKeys = [
  "code.active",
  "topo.stop.engaged",
  "topo.issues",
  "topo.active",
  "common.unknown",
] as const;
const kindKeys = ["ssh", "dns", "net", "ctr", "web", "nas", "ntp", "sys", "other"] as const;

function Artwork({ kind, state }: { kind: number; state: SignalState }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const clock = useRef(0);
  useEffect(() => {
    const el = canvas.current;
    if (!el || !window.ResizeObserver || !window.IntersectionObserver) return;
    const app = el.closest(".app");
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce), (update: slow)");
    let raf = 0,
      last = 0,
      visible = false;
    const tick = (now: number) => {
      if (now - last >= 32) {
        clock.current += Math.min(64, now - last) * (state === 3 ? 0.002 : 0.001);
        draw(el, kind, state, clock.current);
        last = now;
      }
      raf = window.requestAnimationFrame(tick);
    };
    const update = () => {
      window.cancelAnimationFrame(raf);
      if (!visible || document.hidden) return;
      draw(el, kind, state, clock.current);
      if (state !== 1 && state !== 4 && !reduced.matches && app?.getAttribute("data-still") !== "true") {
        last = performance.now();
        raf = window.requestAnimationFrame(tick);
      }
    };
    const intersection = new IntersectionObserver(([entry]) => {
      visible = !!entry?.isIntersecting;
      update();
    });
    const resize = new ResizeObserver(update);
    const motion = new MutationObserver(update);
    if (app) motion.observe(app, { attributes: true, attributeFilter: ["data-still"] });
    intersection.observe(el);
    resize.observe(el);
    reduced.addEventListener("change", update);
    document.addEventListener("visibilitychange", update);
    return () => {
      window.cancelAnimationFrame(raf);
      intersection.disconnect();
      resize.disconnect();
      motion.disconnect();
      reduced.removeEventListener("change", update);
      document.removeEventListener("visibilitychange", update);
    };
  }, [kind, state]);
  return <canvas aria-hidden="true" ref={canvas} />;
}

export function ServiceModule({
  name,
  state,
  expanded,
  onToggle,
  index,
}: {
  name: string;
  state: SignalState;
  expanded: boolean;
  onToggle: () => void;
  index: number;
}) {
  const t = useT(),
    kind = serviceKind(name);
  const label = t(expanded ? "history.shrink" : "history.expand");
  return (
    <button
      className="svc-module"
      type="button"
      aria-expanded={expanded}
      title={label}
      aria-label={label + " · " + name + " · " + t(statusKeys[state])}
      onClick={onToggle}
    >
      <span className="svc-head">
        <span className="svc-unit">
          {String(index + 1).padStart(2, "0")} / {kinds[kind]?.[0] ?? "SYS"}
        </span>
        <span className="svc-status">{t(statusKeys[state])}</span>
      </span>
      <Artwork kind={kind} state={state} />
      <span className="svc-head">
        <strong>{t(`module.${kindKeys[kind] ?? "other"}`)}</strong>
        <span aria-hidden="true">{expanded ? "↙" : "↗"}</span>
      </span>
      <bdi>{name}</bdi>
    </button>
  );
}
