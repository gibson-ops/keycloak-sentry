"""Minimal stand-in for Sentry's ingest endpoint, for integration tests.

Accepts envelope POSTs (/api/<project>/envelope/), un-gzips them if needed, and
appends each event item as one JSON line to /out/events.jsonl.
"""
import gzip
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

OUT = os.environ.get("OUT_DIR", "/out")


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        lines = body.decode("utf-8", "replace").split("\n")
        # Envelope: header line, then (item header, item payload) pairs.
        with open(os.path.join(OUT, "events.jsonl"), "a") as fh:
            for i in range(1, len(lines) - 1, 2):
                try:
                    item = json.loads(lines[i])
                except ValueError:
                    continue
                if item.get("type") == "event":
                    fh.write(lines[i + 1] + "\n")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
