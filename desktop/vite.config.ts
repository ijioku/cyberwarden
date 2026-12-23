// Vite config for the CyberWarden desktop frontend.
import { defineConfig } from "vite";

export default defineConfig({
  // Prevent Vite from obscuring Rust compiler errors.
  clearScreen: false,
  server: {
    // Fixed port matching tauri.conf.json devUrl.
    port: 1425,
    strictPort: true,
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
});
