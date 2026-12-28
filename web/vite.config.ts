import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import bundleGraph from "./bundle-graph.mjs";

// The build output is copied into internal/webui/assets by the Makefile and
// embedded into hometowerd. Relative asset paths keep the console working from
// the loopback root.
export default defineConfig({
  plugins: [
    react(),
    bundleGraph(),
    {
      name: "terminal-style-nonce",
      enforce: "pre",
      transform(code, id) {
        if (!id.endsWith("/@xterm/xterm/lib/xterm.mjs")) return;
        // These style elements are created by the viewport and DOM renderer.
        const styles = /[a-zA-Z_$]+\.(?:mainDocument|_document)\.createElement\("style"\)/g;
        if (code.match(styles)?.length !== 3) this.error("Review xterm style creation after dependency changes");
        return code.replace(
          styles,
          (expr) => `Object.assign(${expr},{nonce:document.querySelector('meta[name=ht-style]')?.content || ""})`,
        );
      },
    },
  ],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
  },
});
