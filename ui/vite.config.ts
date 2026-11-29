import { defineConfig } from "vite";

// The dev server proxies the API, the auth routes, and the hooks to a
// local mercuryd, so cookies stay on one origin.
export default defineConfig({
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8080",
      "/auth": "http://127.0.0.1:8080",
      "/hooks": "http://127.0.0.1:8080",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // Zest tokens use light-dark(). An older target rewrites it to a
    // page-wide media query.
    cssTarget: ["chrome123", "firefox120", "safari17.5"],
  },
});
