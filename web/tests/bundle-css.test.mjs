import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import bundleGraph from "../bundle-graph.mjs";

test("production CSS imports reach the shipped SBOM and notices", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "hometower-css-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const repo = fileURLToPath(new URL("../../", import.meta.url));
  const write = (name, contents) => {
    const path = join(root, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, contents);
  };
  const packages = {
    "direct-style": ".direct-marker { color: red }",
    "empty-style": "",
    "comment-style": "/* ordinary-removed */",
    "license-style": "/*! preserved-license */",
    "bridge-style": '@import "optional-style/style.css";',
    "optional-style": '@import "dev-style/style.css";\n.optional-marker { color: blue }',
    "dev-style": ".dev-marker { color: green }",
    "unused-style": ".unused-marker { color: black }",
  };
  write("package.json", JSON.stringify({
    dependencies: { "direct-style": "1.0.0" },
    optionalDependencies: { "optional-style": "1.0.0" },
    devDependencies: {
      "dev-style": "1.0.0", "unused-style": "1.0.0", "empty-style": "1.0.0",
      "comment-style": "1.0.0", "license-style": "1.0.0", "bridge-style": "1.0.0",
    },
  }));
  write("pnpm-lock.yaml", "packages:\n" + Object.keys(packages).map((name) => `  ${name}@1.0.0:\n`).join(""));
  for (const [name, css] of Object.entries(packages)) {
    const installed = `node_modules/.pnpm/${name}@1.0.0/node_modules/${name}`;
    write(`${installed}/package.json`, JSON.stringify({
      name, version: "1.0.0", license: "MIT",
    }));
    write(`${installed}/style.css`, css);
    write(`${installed}/LICENSE`, `Synthetic license text for ${name}.\n`);
    symlinkSync(join(root, installed), join(root, "node_modules", name), "junction");
  }
  write("index.html", '<script type="module" src="/main.js"></script>');
  write("main.js", `import "direct-style/style.css";
    import "comment-style/style.css";
    import "empty-style/style.css";
    import "bridge-style/style.css";
    import "./app.css";
    console.log("keep the JS chunk");
    import unused from "unused-style/style.css?inline";`);
  write("app.css", '@import "license-style/style.css"; .app-marker { color: orange }');

  const result = await build({ root, configFile: false, logLevel: "silent", plugins: [bundleGraph()], build: { modulePreload: { polyfill: false } } });
  const css = result.output.filter((file) => file.fileName.endsWith(".css")).map((file) => file.source).join("\n");
  assert.match(css, /\.direct-marker\b/);
  assert.match(css, /\.optional-marker\b/);
  assert.match(css, /\.dev-marker\b/);
  assert.match(css, /preserved-license/);
  assert.doesNotMatch(css, /\.unused-marker\b|ordinary-removed/);

  const notice = readFileSync(join(repo, "NOTICE"), "utf8").replace(/^    npm .*\n/gm, "");
  const generate = () => {
    const child = spawnSync(process.env.GO || "go", [
      "run", "./tools/gen-sbom", "-web", root, "-check",
      "-notice", join(root, "NOTICE"), "-notices-out", join(root, "shipped.txt"),
      "-out", join(root, "bom.json"),
    ], { cwd: repo, encoding: "utf8" });
    assert.ifError(child.error);
    return child;
  };
  const rows = (names) => names.map((name) => `    npm ${name} 1.0.0 | MIT\n`).join("");
  const roots = ["direct-style", "optional-style", "license-style"];
  write("NOTICE", notice + rows(["direct-style", "license-style", "dev-style"]));
  const missing = generate();
  assert.equal(missing.status, 1, missing.stderr);
  assert.match(missing.stderr, /NOTICE does not list npm optional-style 1.0.0/);

  write("NOTICE", notice + rows([...roots, "dev-style"]));
  const devManifest = "node_modules/dev-style/package.json";
  write(devManifest, JSON.stringify({ name: "dev-style", version: "1.0.0", license: "GPL-3.0-only" }));
  const denied = generate();
  assert.equal(denied.status, 1, denied.stderr);
  assert.match(denied.stderr, /dev-style 1.0.0 carries the license "GPL-3.0-only" \(runtime\)/);
  write(devManifest, JSON.stringify({ name: "dev-style", version: "1.0.0", license: "MIT" }));

  const allowed = generate();
  assert.equal(allowed.status, 0, allowed.stderr);
  const bom = JSON.parse(readFileSync(join(root, "bom.json"), "utf8"));
  const refs = new Map(bom.dependencies.map(({ ref, dependsOn }) => [ref, dependsOn]));
  const app = refs.get(bom.metadata.component["bom-ref"]);
  const shipped = readFileSync(join(root, "shipped.txt"), "utf8");
  for (const name of Object.keys(packages)) {
    const component = bom.components.find((entry) => entry.name === name);
    const required = roots.includes(name) || name === "dev-style";
    assert.equal(component.scope, required ? "required" : "excluded", name);
    assert.deepEqual(component.licenses, [{ license: { id: "MIT" } }]);
    assert.equal(shipped.includes(`Frontend package ${name} 1.0.0\n`), required);
    assert.equal(app.includes(component["bom-ref"]), roots.includes(name));
  }
  assert.deepEqual(refs.get("pkg:npm/optional-style@1.0.0"), ["pkg:npm/dev-style@1.0.0"]);
  assert.equal(refs.has("pkg:npm/unused-style@1.0.0"), false);
});
