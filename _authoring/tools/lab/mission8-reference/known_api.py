#!/usr/bin/env python3
"""known_api.py: a small teaching API for Mission 8, task 11. Supplied with the Mission.
Lab use only: it listens on 127.0.0.1 and nowhere else. It hands out Northstar's known addresses, two per page.

  NS_API_TOKEN=ns-demo-token-not-a-secret python3 known_api.py          normal answers
  NS_API_TOKEN=ns-demo-token-not-a-secret python3 known_api.py --down   every answer is 503
"""
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

TOKEN = os.environ.get("NS_API_TOKEN", "")
KNOWN = [{"address": "10.20.30.70", "owner": "jdoe"}, {"address": "10.20.30.71", "owner": "jlee"},
         {"address": "10.20.30.5", "owner": "IT admin workstation"}]


class Handler(BaseHTTPRequestHandler):
    def answer(self, status, obj):
        body = (json.dumps(obj) + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if "--down" in sys.argv:
            return self.answer(503, {"error": "temporarily unavailable"})
        if not TOKEN or self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self.answer(401, {"error": "missing or wrong token"})
        page = parse_qs(url.query).get("page", ["1"])[0]
        if url.path != "/api/v1/known" or page not in ("1", "2"):
            return self.answer(404, {"error": "not found"})
        start = (int(page) - 1) * 2
        self.answer(200, {"next": "/api/v1/known?page=2" if page == "1" else None, "known": KNOWN[start:start + 2]})


HTTPServer(("127.0.0.1", 8098), Handler).serve_forever()
