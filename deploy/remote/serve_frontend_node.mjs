#!/usr/bin/env node
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { pipeline } from "node:stream";
import { createGzip } from "node:zlib";

const args = new Map();
for (let index = 2; index < process.argv.length; index += 2) {
  args.set(process.argv[index], process.argv[index + 1]);
}

const root = path.resolve(args.get("--root") || "frontend/dist");
const host = args.get("--host") || "0.0.0.0";
const port = Number(args.get("--port") || 5173);
const apiProxy = new URL(args.get("--api-proxy") || "http://127.0.0.1:8000");

const mimeTypes = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
};

function isApiRequest(url) {
  return url.pathname === "/api" || url.pathname.startsWith("/api/");
}

function sendProxy(req, res) {
  const target = new URL(req.url || "/", apiProxy);
  const headers = { ...req.headers, host: apiProxy.host };
  delete headers.connection;

  const proxyReq = http.request(
    {
      hostname: apiProxy.hostname,
      port: apiProxy.port || 80,
      method: req.method,
      path: `${target.pathname}${target.search}`,
      headers,
      timeout: 120000,
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res);
    }
  );

  proxyReq.on("timeout", () => {
    proxyReq.destroy(new Error("upstream timeout"));
  });
  proxyReq.on("error", (error) => {
    if (!res.headersSent) {
      res.writeHead(502, { "content-type": "application/json; charset=utf-8" });
    }
    res.end(JSON.stringify({ code: 502, msg: "upstream request failed", errors: error.message, data: null }));
  });
  req.pipe(proxyReq);
}

function resolveStaticPath(url) {
  const rawPath = decodeURIComponent(url.pathname);
  const normalized = path.normalize(rawPath).replace(/^(\.\.[/\\])+/, "");
  let candidate = path.join(root, normalized);
  if (!candidate.startsWith(root)) {
    candidate = path.join(root, "index.html");
  }
  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
    return candidate;
  }
  if (!path.extname(candidate)) {
    return path.join(root, "index.html");
  }
  return "";
}

function shouldGzip(req, contentType) {
  if (!String(req.headers["accept-encoding"] || "").includes("gzip")) return false;
  return /text|javascript|json|svg|xml/.test(contentType);
}

function sendStatic(req, res) {
  const url = new URL(req.url || "/", "http://localhost");
  const filePath = resolveStaticPath(url);
  if (!filePath || !fs.existsSync(filePath)) {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    res.end("Not found");
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentType = mimeTypes[ext] || "application/octet-stream";
  const isHtml = ext === ".html";
  const headers = {
    "content-type": contentType,
    "cache-control": "no-store, no-cache, must-revalidate, max-age=0",
  };
  const gzip = shouldGzip(req, contentType);
  if (gzip) {
    headers["content-encoding"] = "gzip";
    headers.vary = "Accept-Encoding";
  } else {
    headers["content-length"] = fs.statSync(filePath).size;
  }
  res.writeHead(200, headers);
  if (req.method === "HEAD") {
    res.end();
    return;
  }

  const stream = fs.createReadStream(filePath);
  if (gzip) {
    pipeline(stream, createGzip(), res, () => {});
    return;
  }
  pipeline(stream, res, () => {});
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", "http://localhost");
  if (isApiRequest(url)) {
    sendProxy(req, res);
    return;
  }
  sendStatic(req, res);
});

server.listen(port, host, () => {
  console.log(`Serving ${root} on http://${host}:${port}`);
});
