import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Nombres fijos: el resultado queda en ../ui/app y cargo lo mete adentro del .exe con include_str!.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "../ui/app",
    emptyOutDir: true,
    target: "chrome120",
    modulePreload: false,
    rollupOptions: { output: { entryFileNames: "app.js", assetFileNames: "app[extname]", codeSplitting: false } },
  },
});
