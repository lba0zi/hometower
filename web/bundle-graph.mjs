import { rmSync, writeFileSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";

const sourcePath = (id) => id.split("?")[0].replaceAll("\\", "/");
const fromPackage = (id) => isAbsolute(id) && id.includes("/node_modules/");

export default function bundleGraph() {
  let root;
  let manifest;
  const styles = new Map();
  const renderedStyles = new Set();
  const entries = new Set();

  const cssImports = {
    postcssPlugin: "hometower-css-imports",
    OnceExit(css, { result }) {
      const id = result.opts.from.replaceAll("\\", "/");
      const imports = result.messages.filter(({ type, plugin, parent }) =>
        type === "dependency" && plugin === "postcss-import" && parent);
      const sources = new Set();
      const comments = [];
      css.walk((node) => {
        const file = node.source?.input.file;
        if (!file) return;
        if (node.type === "comment") comments.push([sourcePath(file), node.toString()]);
        else sources.add(sourcePath(file));
      });
      styles.set(id, { imports, sources, comments });
    },
  };
  return {
    name: "hometower-bundle-graph",
    apply: "build",
    config(config) {
      // Vite inserts its own postcss-import before the configured plugins.
      // Register in the same pipeline so resolution, recursion and
      // deduplication are exactly those used to build the stylesheet.
      const postcss = config.css?.postcss;
      if (typeof postcss === "string") {
        throw new Error("HomeTower bundle reporting requires inline PostCSS configuration");
      }
      // Vite merges this addition with any other inline PostCSS settings.
      return { css: { postcss: { plugins: [cssImports] } } };
    },
    configResolved(config) {
      root = config.root;
      manifest = resolve(root, "node_modules", ".hometower-bundle-graph.json");
    },
    buildStart() {
      rmSync(manifest, { force: true });
      styles.clear();
      renderedStyles.clear();
      entries.clear();
    },
    renderChunk(_code, chunk) {
      // Vite removes pure CSS chunks before writeBundle. At render time
      // Rollup has already chosen which modules survive tree shaking.
      if (chunk.isEntry && chunk.facadeModuleId) entries.add(chunk.facadeModuleId);
      for (const [id, info] of Object.entries(chunk.modules)) {
        if (styles.has(id) && (!id.includes("?inline") || info.renderedLength)) {
          renderedStyles.add(id);
        }
      }
    },
    writeBundle(_options, bundle) {
      const path = (id) => relative(root, id).split(sep).join("/");
      const owners = new Map();
      const starts = new Set(entries);
      const cssEdges = new Map();
      const css = Object.values(bundle).filter((file) =>
        file.type === "asset" && file.fileName.endsWith(".css")).map((file) => file.source);
      for (const id of renderedStyles) {
        const { imports, sources, comments } = styles.get(id);
        // Minification removes ordinary comments but can preserve license
        // notices. Check the output instead of guessing from their spelling.
        for (const [file, comment] of comments) {
          if (css.some((output) => output.includes(comment))) sources.add(file);
        }
        const entry = sourcePath(id);
        if (sources.has(entry) && fromPackage(entry)) owners.set(id, path(entry));
        // Namespace inlined sources by the stylesheet being compiled. The
        // same file can also occur as a separate Rollup module.
        const key = (file) => file === entry ? id : `\0css-import:${id}\0${file}`;
        for (const { file, parent } of imports) {
          const child = sourcePath(file);
          const importer = key(sourcePath(parent));
          const dependency = key(child);
          if (!cssEdges.has(importer)) cssEdges.set(importer, new Set());
          cssEdges.get(importer).add(dependency);
          if (sources.has(child) && fromPackage(child)) owners.set(dependency, path(child));
        }
      }
      for (const file of Object.values(bundle)) {
        if (file.type === "asset") {
          for (const source of file.originalFileNames) {
            const id = sourcePath(resolve(root, source));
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
          const source = sourcePath(id);
          if (!fromPackage(source)) continue;
          // A CSS import may survive as a zero-byte side-effect module.
          // Its sources and import edges were handled above. Nonempty JS
          // (including CSS module exports) is itself a contribution.
          if (info.renderedLength) owners.set(id, path(source));
        }
      }
      const deps = (id) => {
        const info = this.getModuleInfo(id);
        return [...(info?.importedIds ?? []), ...(info?.dynamicallyImportedIds ?? []), ...(cssEdges.get(id) ?? [])];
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
