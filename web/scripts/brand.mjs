// Render the exact frontend vectors for README and binary packaging.
import { readFile, writeFile } from "node:fs/promises";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";
const vite = await createServer({
  server: { middlewareMode: true, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true, include: [] },
  appType: "custom",
});
try {
  const { default: Mark, StationID } = await vite.ssrLoadModule("/src/components/BrandMark.tsx");
  const render = (component, props) => renderToStaticMarkup(createElement(component, props)) + "\n";
  const small = render(Mark, { icon: true });
  const assets = {
    "public/favicon.svg": small,
    "../docs/assets/hometower-favicon.svg": small,
    "../docs/assets/hometower-lockup-dark.svg": render(StationID, {}),
    "../docs/assets/hometower-lockup-light.svg": render(StationID, { light: true }),
    "../docs/assets/hometower-mark.svg": render(StationID, { mark: true }),
    "../docs/assets/hometower-1984.svg": render(StationID, { poster: true }),
  };
  for (const [name, data] of Object.entries(assets)) {
    if (process.argv.includes("--write")) await writeFile(name, data);
    else if ((await readFile(name, "utf8")) !== data)
      throw Error(name + " needs regeneration with node scripts/brand.mjs --write");
  }
  console.log("HomeTower · verified " + Object.keys(assets).length + " SVG assets");
} finally {
  await vite.close();
}
