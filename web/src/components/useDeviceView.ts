import { useCallback, useState } from "react";

export function orderedDevices<D extends { id: string }>(devices: D[], pins: string[]) {
  if (!pins.length) return devices;
  const pinned = new Set(pins);
  return [...devices].sort((a, b) => Number(pinned.has(b.id)) - Number(pinned.has(a.id)));
}

// Both presentations use device IDs. Sorting, renaming or filtering must
// never retarget a management action to the first visible device.
export function useDeviceView() {
  const [pins, setPins] = useState<string[]>([]);
  const [selected, choose] = useState("");
  const [grid, setGrid] = useState(false);
  const [mapDevice, setMapDevice] = useState<string | null>(null);
  const selectDevice = useCallback((id: string) => {
    if (id) choose(id);
    setMapDevice(id);
  }, []);
  function openMap(id = "") {
    selectDevice(id);
    window.scrollTo(0, 0);
    if (!id) requestAnimationFrame(() => document.querySelector<HTMLElement>(".overview h2")?.focus({ preventScroll: true }));
  }
  function showBeacon() {
    setMapDevice(null);
    window.scrollTo(0, 0);
    requestAnimationFrame(() => document.querySelector<HTMLElement>(".b-links")?.focus({ preventScroll: true }));
  }
  function togglePin(id: string) {
    setPins(ids => ids.includes(id) ? ids.filter(p => p !== id) : [...ids, id]);
  }
  return {
    mapOpen: mapDevice !== null,
    showBeacon, openMap,
    mapProps: { pins, togglePin, deviceId: mapDevice ?? "", selectDevice },
    homeProps: { pins, selected, choose },
    beaconProps: { grid, setGrid, openMap },
  };
}
