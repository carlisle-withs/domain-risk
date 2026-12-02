#!/usr/bin/env python3
import argparse
import os
import sys
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server


class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    allow_reuse_address = True


class QuietHandler(WSGIRequestHandler):
    def address_string(self):
        return self.client_address[0]


def main():
    parser = argparse.ArgumentParser(description="Serve Django over a threaded WSGI server.")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--settings", default=os.environ.get("DJANGO_SETTINGS_MODULE", "drf_admin.settings.dev"))
    args = parser.parse_args()

    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if root_dir not in sys.path:
        sys.path.insert(0, root_dir)
    apps_dir = os.path.join(root_dir, "drf_admin", "apps")
    if apps_dir not in sys.path:
        sys.path.insert(0, apps_dir)

    os.environ.setdefault("DJANGO_SETTINGS_MODULE", args.settings)

    from django.core.wsgi import get_wsgi_application

    application = get_wsgi_application()
    with make_server(args.host, args.port, application, server_class=ThreadingWSGIServer, handler_class=QuietHandler) as httpd:
        print(f"threaded-wsgi listening on {args.host}:{args.port}", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()
