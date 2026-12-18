#!/usr/bin/env node
/* Zero-dependency i18n integrity check.
 *
 * Validates every locale against the canonical English dictionary:
 *  1. exact key parity (no missing, no extra, no duplicates),
 *  2. no empty or whitespace-only translation,
 *  3. exact {placeholder} token set parity for every key.
 */
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const localesDir = join(here, "..", "src", "i18n", "locales");
const canonical = "en.ts";

function parseLocale(file) {
  const source = readFileSync(join(localesDir, file), "utf8");
  const body = source.slice(source.indexOf("export const"));
  const entries = [];
  const pattern = /"((?:[^"\\]|\\.)*)"\s*:\s*"((?:[^"\\]|\\.)*)"/g;
  let match;
  while ((match = pattern.exec(body)) !== null) {
    entries.push([match[1], match[2]]);
  }
  return entries;
}

function placeholders(value) {
  const found = new Set();
  const pattern = /\{(\w+)\}/g;
  let match;
  while ((match = pattern.exec(value)) !== null) {
    found.add(match[1]);
  }
  return found;
}

function sameSet(a, b) {
  if (a.size !== b.size) {
    return false;
  }
  for (const item of a) {
    if (!b.has(item)) {
      return false;
    }
  }
  return true;
}

const files = readdirSync(localesDir)
  .filter((name) => name.endsWith(".ts"))
  .sort();

if (!files.includes(canonical)) {
  console.error(`check-i18n: missing canonical locale ${canonical}`);
  process.exit(1);
}

const canonicalEntries = parseLocale(canonical);
const canonicalMap = new Map();
for (const [key, value] of canonicalEntries) {
  if (canonicalMap.has(key)) {
    console.error(`check-i18n: duplicate key in ${canonical}: ${key}`);
    process.exit(1);
  }
  canonicalMap.set(key, value);
}

let failures = 0;
const fail = (message) => {
  console.error(`check-i18n: ${message}`);
  failures += 1;
};

for (const file of files) {
  const entries = parseLocale(file);
  const map = new Map();
  for (const [key, value] of entries) {
    if (map.has(key)) {
      fail(`${file}: duplicate key ${key}`);
      continue;
    }
    map.set(key, value);
  }

  for (const key of canonicalMap.keys()) {
    if (!map.has(key)) {
      fail(`${file}: missing key ${key}`);
    }
  }
  for (const key of map.keys()) {
    if (!canonicalMap.has(key)) {
      fail(`${file}: extra key ${key}`);
    }
  }

  for (const [key, value] of map) {
    if (value.trim() === "") {
      fail(`${file}: empty translation for ${key}`);
      continue;
    }
    const expected = canonicalMap.get(key);
    if (expected === undefined) {
      continue;
    }
    const got = placeholders(value);
    const want = placeholders(expected);
    if (!sameSet(got, want)) {
      const gotList = [...got].sort().join(", ") || "none";
      const wantList = [...want].sort().join(", ") || "none";
      fail(`${file}: placeholder mismatch for ${key} (got {${gotList}}, expected {${wantList}})`);
    }
  }

  if (entries.length !== canonicalMap.size) {
    fail(`${file}: parsed ${entries.length} entries, expected ${canonicalMap.size}`);
  }
}

if (failures > 0) {
  console.error(`check-i18n: ${failures} problem(s) found`);
  process.exit(1);
}

console.log(
  `check-i18n: ok (${files.length} locales, ${canonicalMap.size} keys, placeholders and non-empty values verified)`,
);
