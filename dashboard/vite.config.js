import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import tailwindcss from "tailwindcss";

const services = {
  "/api/decisions": [process.env.DECISION_ENGINE_URL || "http://localhost:8080", "/decisions"],
  "/api/detections": [process.env.DECISION_ENGINE_URL || "http://localhost:8080", "/detections"],
  "/api/actions": [process.env.ENFORCEMENT_URL || "http://localhost:8090", "/actions"],
  "/api/audit/events": [process.env.AUDIT_LOG_URL || "http://localhost:8010", "/events"],
  "/api/audit/verify": [process.env.AUDIT_LOG_URL || "http://localhost:8010", "/verify"]
};

const proxy = Object.fromEntries(
  Object.entries(services).map(([prefix, [target, path]]) => [
    prefix,
    { target, rewrite: (requestPath) => path + requestPath.slice(prefix.length) }
  ])
);

function restrictApi(server) {
  server.middlewares.use((req, res, next) => {
    const path = req.url.split("?")[0];
    if (!path.startsWith("/api/")) return next();
    if (req.method === "GET" && Object.hasOwn(services, path)) return next();
    if (req.method === "POST" && /^\/api\/decisions\/[a-f0-9-]{36}\/approve$/.test(path)) {
      const origin = req.headers.origin;
      if (!origin || [`http://${req.headers.host}`, `https://${req.headers.host}`].includes(origin)) {
        return next();
      }
    }
    res.writeHead(403, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "Request is unavailable through the dashboard API" }));
  });
}

export default defineConfig({
  plugins: [react(), {
    name: "restrict-dashboard-api",
    configureServer: restrictApi,
    configurePreviewServer: restrictApi
  }],
  css: { postcss: { plugins: [tailwindcss()] } },
  server: { proxy, strictPort: true, cors: false },
  preview: { proxy, strictPort: true, cors: false }
});
