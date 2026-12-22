import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { build } from "vite";
import bundleGraph from "../bundle-graph.mjs";

test("production output records directly imported optional and development packages and real import edges", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "hometower-vite-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  async function put(file, contents) {
    const path = join(root, file);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, contents);
  }
  await put("package.json", JSON.stringify({
    optionalDependencies: { optional: "1.0.0" },
    devDependencies: { testing: "1.0.0", unused: "1.0.0" },
  }));
  for (const [name, code] of Object.entries({
    optional: `import { marker } from "testing"; export const label = "optional fixture " + marker;`,
    testing: `export const marker = "development fixture";`,
    unused: `export const marker = "unused fixture";`,
  })) {
    await put(`node_modules/${name}/package.json`, JSON.stringify({
      name, version: "1.0.0", type: "module", main: "index.js",
      optionalDependencies: { missing: "1.0.0" },
    }));
    await put(`node_modules/${name}/index.js`, code);
  }
  await put("index.html", '<script type="module" src="/entry.js"></script>');
  await put("entry.js", `import { label } from "optional"; import { marker } from "testing";
    import { marker as unused } from "unused"; console.log(label, marker);`);
  const result = await build({ configFile: false, root, plugins: [bundleGraph()], logLevel: "silent" });
  const code = result.output.find((file) => file.type === "chunk").code;
  assert.match(code, /optional fixture/);
  assert.match(code, /development fixture/);
  assert.doesNotMatch(code, /unused fixture/);
  const optional = "node_modules/optional/index.js";
  const testing = "node_modules/testing/index.js";
  const vite = "node_modules/vite/package.json";
  const manifest = JSON.parse(await readFile(join(root, "node_modules/.hometower-bundle-graph.json"), "utf8"));
  assert.deepEqual(manifest, {
    modules: { [vite]: [], [optional]: [testing], [testing]: [] },
    roots: [optional, testing, vite],
  });
});
