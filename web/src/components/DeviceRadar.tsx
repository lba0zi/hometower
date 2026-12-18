import type { Device, Grant } from "../types";
import { useLang, useT } from "../i18n";
import { formatBytes, formatStamp, isUnset } from "../format";
import { CapacityBar, CapacityRing } from "./Capacity";
import { DiskIcon, PlatformIcon } from "./Icons";

interface DeviceRadarProps {
  devices: Device[];
  busy: boolean;
  onRevoke: (client: string, deviceId: string) => void;
}

function adoptionTone(adoption: Device["adoption"]): string {
  switch (adoption) {
    case "managed":
      return "chip ok";
    case "pairable":
    case "pending_verify":
      return "chip warn";
    default:
      return "chip stop";
  }
}

function reachTone(reachability: Device["reachability"]): string {
  switch (reachability) {
    case "online":
      return "chip ok";
    case "offline":
      return "chip stop";
    default:
      return "chip";
  }
}

function serviceTone(state: string): string {
  const normalized = state.toLowerCase();
  if (normalized === "active" || normalized === "running") {
    return "pill";
  }
  if (normalized === "failed" || normalized === "inactive" || normalized === "dead") {
    return "pill bad";
  }
  return "pill off";
}

export default function DeviceRadar({ devices, busy, onRevoke }: DeviceRadarProps) {
  const t = useT();
  const lang = useLang();
  if (devices.length === 0) {
    return <p className="empty">{t("dev.empty")}</p>;
  }
  return (
    <div className="device-grid">
      {devices.map((device) => {
        const grants = device.grants ?? [];
        const volumes = device.volumes ?? [];
        const services = device.services ?? [];
        const active = grants.filter((grant) => !grant.revoked);
        const revoked = grants.filter((grant) => grant.revoked);
        return (
          <article className="card device" key={device.id}>
            <div className="device-head">
              <span className="device-icon">
                <PlatformIcon platform={device.platform} />
              </span>
              <div>
                <p className="device-name">{device.code}</p>
                <p className="device-meta">
                  {device.hostname} · {device.platform}
                </p>
                <p className="device-meta mono">
                  {device.address} · {t("dev.lastSeen")} {formatStamp(device.lastSeen, lang)}
                </p>
              </div>
            </div>

            <div className="chip-row">
              <span className="chip">
                <span
                  className={
                    device.reachability === "online"
                      ? "pulse"
                      : device.reachability === "offline"
                        ? "pulse stop"
                        : "pulse idle"
                  }
                />
                {device.reachability === "online"
                  ? t("dev.online")
                  : device.reachability === "offline"
                    ? t("dev.offline")
                    : t("dev.unknownReach")}
              </span>
              <span className={adoptionTone(device.adoption)}>{t(`dev.adoption.${device.adoption}`)}</span>
              <span className={reachTone(device.reachability)}>{device.reachability}</span>
            </div>

            {device.remoteCleanupPending && (
              <div className="notice stop">
                <span className="notice-dot" />
                <div className="notice-body">
                  <span className="notice-title">{t("dev.grant.cleanup")}</span>
                  <span>{t("dev.cleanupPending")}</span>
                </div>
              </div>
            )}
            {device.reachability !== "online" && (
              <div className="notice warn">
                <span className="notice-dot" />
                <div className="notice-body">
                  <span>{t("dev.unreachable")}</span>
                </div>
              </div>
            )}

            <div className="device-block">
              <p className="block-title">
                <DiskIcon width={13} height={13} /> {t("dev.volumes")}
              </p>
              {volumes.length === 0 ? (
                <p className="hint">{t("dev.noVolumes")}</p>
              ) : (
                <div className="volumes">
                  {volumes.map((volume) => (
                    <div className="volume" key={volume.mount}>
                      <CapacityRing
                        percent={volume.usedPercent}
                        label={`${volume.mount} ${volume.usedPercent}%`}
                      />
                      <div>
                        <p className="volume-name">{volume.mount}</p>
                        <p className="volume-meta">
                          {volume.filesystem} · {t("dev.used")} {formatBytes(volume.usedBytes)} /{" "}
                          {formatBytes(volume.totalBytes)}
                        </p>
                        <CapacityBar
                          percent={volume.usedPercent}
                          label={`${volume.mount} ${volume.usedPercent}%`}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="device-block">
              <p className="block-title">{t("dev.services")}</p>
              {services.length === 0 ? (
                <p className="hint">{t("dev.noServices")}</p>
              ) : (
                <div className="pills">
                  {services.map((unit) => (
                    <span className={serviceTone(unit.state)} key={unit.name}>
                      <span className="pill-name">{unit.name}</span>
                      <span className="pill-state">{unit.state}</span>
                      <span className="pill-flag">
                        {unit.enabled ? t("dev.service.enabled") : t("dev.service.disabled")}
                      </span>
                      {unit.detail !== "" && <span className="pill-detail">{unit.detail}</span>}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="device-block">
              <p className="block-title">{t("dev.grants")}</p>
              {active.length === 0 && revoked.length === 0 ? (
                <p className="hint">{t("dev.noGrants")}</p>
              ) : (
                <div className="grants">
                  {active.map((grant) => (
                    <GrantRow
                      key={`${grant.client}-${grant.deviceId}`}
                      grant={grant}
                      busy={busy}
                      onRevoke={onRevoke}
                      deviceId={device.id}
                    />
                  ))}
                  {revoked.map((grant) => (
                    <GrantRow
                      key={`${grant.client}-${grant.deviceId}-revoked`}
                      grant={grant}
                      busy={busy}
                      onRevoke={onRevoke}
                      deviceId={device.id}
                    />
                  ))}
                </div>
              )}
            </div>
          </article>
        );
      })}
    </div>
  );
}

interface GrantRowProps {
  grant: Grant;
  deviceId: string;
  busy: boolean;
  onRevoke: (client: string, deviceId: string) => void;
}

function GrantRow({ grant, deviceId, busy, onRevoke }: GrantRowProps) {
  const t = useT();
  const lang = useLang();
  return (
    <div className={grant.revoked ? "grant revoked" : "grant"}>
      <span className="grant-name mono">{grant.client}</span>
      {(grant.actions ?? []).map((action) => (
        <span className="tag" key={action}>
          {action}
        </span>
      ))}
      {grant.remoteCleanupPending && <span className="chip stop">{t("dev.grant.cleanup")}</span>}
      {grant.revoked && (
        <span className="chip">
          {t("dev.grant.revoked")}
          {grant.revokedAt !== undefined && !isUnset(grant.revokedAt)
            ? ` · ${t("dev.grant.revokedAt", { time: formatStamp(grant.revokedAt, lang) })}`
            : ""}
        </span>
      )}
      {!grant.revoked && (
        <div className="grant-actions">
          <button type="button" className="btn btn-sm btn-danger" disabled={busy} onClick={() => onRevoke(grant.client, deviceId)}>
            {t("common.revoke")}
          </button>
        </div>
      )}
    </div>
  );
}
