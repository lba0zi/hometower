import { rmSync, writeFileSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";

export default function bundleGraph() {
  let root;
  let manifest;
  return {
    name: "hometower-bundle-graph",
    apply: "build",
    configResolved(config) {
      root = config.root;
      manifest = resolve(root, "node_modules", ".hometower-bundle-graph.json");
    },
    buildStart() {
      rmSync(manifest, { force: true });
    },
    writeBundle(_options, bundle) {
      const path = (id) => relative(root, id).split(sep).join("/");
      const fromPackage = (id) => id.replaceAll("\\", "/").includes("/node_modules/");
      const owners = new Map();
      const starts = new Set();
      for (const file of Object.values(bundle)) {
        if (file.type === "asset") {
          for (const source of file.originalFileNames) {
            const id = resolve(root, source);
            if (fromPackage(id)) {
              owners.set(id, path(id));
              starts.add(id);
            }
          }
          continue;
        }
        if (file.isEntry && file.facadeModuleId) starts.add(file.facadeModuleId);
        for (const [id, info] of Object.entries(file.modules)) {
          // Vite emits browser code from virtual modules as well as from
          // resolved files. The CommonJS helper is bundled in Vite's toolchain.
          if (info.renderedLength && (id.startsWith("\0vite/") || id === "\0commonjsHelpers.js")) {
            owners.set(id, "node_modules/vite/package.json");
            continue;
          }
          const source = id.split("?")[0];
          if (!isAbsolute(source) || !fromPackage(source)) continue;
          if (info.renderedLength || /\.css$/.test(source)) owners.set(id, path(source));
        }
      }
      const deps = (id) => {
        const info = this.getModuleInfo(id);
        return [...(info?.importedIds ?? []), ...(info?.dynamicallyImportedIds ?? [])];
      };
      // Collapse application, virtual and tree-shaken modules between emitted
      // modules. Keep the recorded links to dynamic chunks as well.
      const reachable = (ids) => {
        const seen = new Set();
        const found = new Set();
        const pending = [...ids];
        while (pending.length) {
          const id = pending.pop();
          if (seen.has(id)) continue;
          seen.add(id);
          if (owners.has(id)) found.add(owners.get(id));
          else pending.push(...deps(id));
        }
        return [...found].sort();
      };
      const modules = Object.create(null);
      for (const [id, source] of owners) {
        modules[source] = [...new Set([...(modules[source] ?? []), ...reachable(deps(id))])].sort();
      }
      writeFileSync(manifest, JSON.stringify({ modules, roots: reachable(starts) }) + "\n");
    },
  };
}
