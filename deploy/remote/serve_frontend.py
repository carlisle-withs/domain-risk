#!/usr/bin/env python3
import argparse
import functools
import http.client
import os
from urllib.parse import urlparse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


class SpaHandler(SimpleHTTPRequestHandler):
    api_proxy_base = "http://127.0.0.1:8000"

    def end_headers(self):
        parsed = urlparse(self.path)
        path = parsed.path
        lower_path = path.lower()

        if path == "/" or path.endswith(".html"):
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")
        elif lower_path.endswith((".js", ".css")):
            self.send_header("Cache-Control", "no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Expires", "0")

        super().end_headers()

    def is_api_request(self) -> bool:
        parsed = urlparse(self.path)
        return parsed.path == "/api" or parsed.path.startswith("/api/")

    def _build_proxy_connection(self):
        upstream = urlparse(self.api_proxy_base)
        if upstream.scheme == "https":
            conn = http.client.HTTPSConnection(upstream.hostname, upstream.port or 443, timeout=30)
        else:
            conn = http.client.HTTPConnection(upstream.hostname, upstream.port or 80, timeout=30)
        return conn, upstream

    def proxy_request(self):
        content_length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(content_length) if content_length else None
        conn, upstream = self._build_proxy_connection()
        headers = {
            key: value
            for key, value in self.headers.items()
            if key.lower() not in {"host", "connection", "content-length"}
        }
        headers["Host"] = upstream.netloc

        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            response = conn.getresponse()
            payload = response.read()
        except Exception as exc:  # pragma: no cover - deployment path
            self.send_error(502, f"Upstream request failed: {exc}")
            return
        finally:
            conn.close()

        self.send_response(response.status, response.reason)
        skip_headers = {
            "connection",
            "content-length",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailers",
            "transfer-encoding",
            "upgrade",
        }
        for key, value in response.getheaders():
            if key.lower() in skip_headers:
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):
        if self.is_api_request():
            self.proxy_request()
            return
        super().do_GET()

    def do_HEAD(self):
        if self.is_api_request():
            self.proxy_request()
            return
        super().do_HEAD()

    def do_POST(self):
        if self.is_api_request():
            self.proxy_request()
            return
        self.send_error(405, "Method Not Allowed")

    def do_PUT(self):
        if self.is_api_request():
            self.proxy_request()
            return
        self.send_error(405, "Method Not Allowed")

    def do_PATCH(self):
        if self.is_api_request():
            self.proxy_request()
            return
        self.send_error(405, "Method Not Allowed")

    def do_DELETE(self):
        if self.is_api_request():
            self.proxy_request()
            return
        self.send_error(405, "Method Not Allowed")

    def do_OPTIONS(self):
        if self.is_api_request():
            self.proxy_request()
            return
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.end_headers()

    def send_head(self):
        parsed = urlparse(self.path)
        path = parsed.path
        full_path = os.path.join(self.directory, path.lstrip("/"))
        if path == "/" or path.endswith(".html") or path.lower().endswith((".js", ".css")):
            for header_name in ("If-Modified-Since", "If-None-Match"):
                if header_name in self.headers:
                    del self.headers[header_name]
        if path == "/" or (not os.path.splitext(path)[1] and not os.path.exists(full_path)):
            self.path = "/index.html"
        return super().send_head()


def main():
    parser = argparse.ArgumentParser(description="Serve a Vite SPA build with history API fallback.")
    parser.add_argument("--root", required=True, help="Directory containing the built frontend assets.")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5173)
    parser.add_argument("--api-proxy", default="http://127.0.0.1:8000", help="Upstream base URL for /api requests.")
    args = parser.parse_args()

    SpaHandler.api_proxy_base = args.api_proxy
    handler = functools.partial(SpaHandler, directory=args.root)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"Serving {args.root} on http://{args.host}:{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
