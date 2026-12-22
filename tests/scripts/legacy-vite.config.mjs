import config from "../vite.config.ts";
import bundleGraph from "./.hometower-bundle-graph.mjs";

// The two historical tags share a static Vite configuration. Add reporting to
// the production build while leaving their source, dependencies and output
// configuration tied to the tagged tree.
export default { ...config, plugins: [...config.plugins, bundleGraph()] };
