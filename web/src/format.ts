/** Shared formatting helpers. No locale dependent external dependency. */

const BYTE_UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "-";
  }
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const digits = unit === 0 ? 0 : 1;
  return `${value.toFixed(digits)} ${BYTE_UNITS[unit] ?? "B"}`;
}

/** isUnset reports an absent or zero Go timestamp, which must never be shown. */
export function isUnset(value: string | undefined): value is undefined {
  return value === undefined || value === "" || value.startsWith("0001-01-01");
}

function localeTag(lang?: string): string | undefined {
  return lang === undefined || lang === "" ? undefined : lang;
}

export function formatClock(value?: string, lang?: string): string {
  if (isUnset(value)) {
    return "-";
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toLocaleTimeString(localeTag(lang));
}

export function formatStamp(value?: string, lang?: string): string {
  if (isUnset(value)) {
    return "-";
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toLocaleString(localeTag(lang));
}

export function clampPercent(value: number): number {
  if (!Number.isFinite(value)) {
    return 0;
  }
  return Math.min(100, Math.max(0, value));
}

/** level maps a used percentage to the visual severity of a capacity chart. */
export function level(usedPercent: number): "ok" | "warn" | "stop" {
  if (usedPercent >= 90) {
    return "stop";
  }
  if (usedPercent >= 75) {
    return "warn";
  }
  return "ok";
}
