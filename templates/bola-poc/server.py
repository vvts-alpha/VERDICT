#!/usr/bin/env python3
"""Local-only BOLA authorization PoC server.

Seeded mock accounts:
- token-owner-a owns item 1
- token-user-b is authenticated but owns no paid-work items
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

HOST = "127.0.0.1"
PORT = 18080

ACCOUNTS = {
    "token-owner-a": {"account_id": "account-a"},
    "token-user-b": {"account_id": "account-b"},
}

ITEMS = {
    "1": {
        "id": "1",
        "owner": "account-a",
        "title": "Mock paid work",
        "content": "protected paid-work payload",
    }
}


class BolaHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        account = ACCOUNTS.get(self._bearer_token())
        if account is None:
            self._json_response(401, {"error": "valid bearer token required"})
            return

        parts = urlsplit(self.path).path.strip("/").split("/")
        if len(parts) != 3 or parts[1] != "item" or parts[0] not in {"secure", "vulnerable"}:
            self._json_response(404, {"error": "not found"})
            return

        mode, _, item_id = parts
        item = ITEMS.get(item_id)
        if item is None:
            self._json_response(404, {"error": "item not found"})
            return

        if mode == "secure" and item["owner"] != account["account_id"]:
            self._json_response(403, {"error": "item belongs to another account"})
            return

        # The vulnerable route intentionally omits the object ownership check.
        self._json_response(200, item)

    def _bearer_token(self):
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer":
            return ""
        return token

    def _json_response(self, status, payload):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    server = ThreadingHTTPServer((HOST, PORT), BolaHandler)
    print(f"local BOLA PoC listening on http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
