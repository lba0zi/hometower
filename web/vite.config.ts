import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The build output is copied into internal/webui/assets by the Makefile and
// embedded into hometowerd. Relative asset paths keep the console working from
// the loopback root.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
  },
});
