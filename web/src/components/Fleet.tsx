import { useState } from "react";
import { Beacon, type BeaconOptions } from "../beacon/Beacon";
import { useT } from "../i18n";
import type { Device, OnboardDevice } from "../types";
import { StationID } from "./BrandMark";
import { orderedDevices } from "./useDeviceView";

export function Fleet<D extends Device | OnboardDevice>({
  devices: inventory,
  beacon,
  pins,
  kind,
  busy,
  selected,
  choose,
  empty,
}: {
  beacon: BeaconOptions;
  pins: string[];
  devices: D[];
  kind: (device: D) => string | undefined;
  busy: boolean;
  selected: string;
  choose: (id: string) => void;
  empty: string;
}) {
  const t = useT();
  const devices = orderedDevices(inventory, pins);
  const [initial] = useState(() => devices[0]?.id);
  const current = devices.find((d) => d.id === (selected || initial)) ?? devices[0];
  if (!current) {
    return (
      <div className="bench first-use">
        <StationID light={beacon.day} />
        <p className="empty">{empty}</p>
        {beacon.discover && (
          <button className="btn btn-primary" type="button" onClick={beacon.discover}>
            {t("ui.discovery")} →
          </button>
        )}
      </div>
    );
  }
  return <Beacon options={beacon} devices={devices} current={current} busy={busy} select={choose} kind={kind} />;
}
