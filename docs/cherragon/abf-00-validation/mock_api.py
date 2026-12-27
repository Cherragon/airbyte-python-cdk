"""Loopback mock API: each stream accepts only its own stock authenticator."""

import base64
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

EXPECTED = {
    "/api_key": ("X-Api-Key", "fixture-key"),
    "/bearer": ("Authorization", "Bearer fixture-key"),
    "/basic": ("Authorization", "Basic " + base64.b64encode(b"fixture-user:fixture-key").decode()),
    "/oauth": ("Authorization", "Bearer fixture-access-token"),
}


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        header, value = EXPECTED.get(url.path, (None, None))
        if header is None:
            return self.reply(404, {"error": "unknown path"})
        if self.headers.get(header) != value:
            return self.reply(401, {"error": "unauthorized"})
        offset = int(parse_qs(url.query).get("offset", ["0"])[0])
        self.reply(
            200, {"items": [{"id": i, "name": f"r{i}"} for i in range(offset, min(offset + 2, 5))]}
        )

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        ok = form.get("refresh_token") == ["fixture-refresh"] and form.get("client_secret") == [
            "fixture-key"
        ]
        self.reply(
            200, {"access_token": "fixture-access-token", "expires_in": 3600}
        ) if ok else self.reply(401, {"error": "invalid_client"})

    def log_message(self, *_):
        pass


ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), Handler).serve_forever()
