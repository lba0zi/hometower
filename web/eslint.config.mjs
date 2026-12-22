import tseslint from "typescript-eslint";

export default tseslint.config(
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}", "vite.config.ts", "bundle-graph.mjs", "tests/**/*.mjs"],
    rules: {
      eqeqeq: "error",
      "no-debugger": "error",
    },
  },
);
