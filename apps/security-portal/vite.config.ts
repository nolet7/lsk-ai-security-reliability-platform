import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// Same paths as nginx.conf.template, so the browser sees one origin in every environment.
const services = { gateway: 8001, mcp: 8002, approval: 8003, audit: 8004, evaluation: 8005, incidents: 8006 };
const proxy = Object.fromEntries(
  Object.entries(services).map(([name, port]) => [
    `/api/${name}`,
    { target: `http://127.0.0.1:${port}`, rewrite: (path: string) => path.slice(`/api/${name}`.length) },
  ]),
);

export default defineConfig({
  plugins: [react()],
  server: { proxy },
  preview: { proxy },
  build: { sourcemap: false },
  test: { environment: "jsdom" },
});
