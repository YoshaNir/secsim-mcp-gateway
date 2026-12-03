#!/usr/bin/env python3
"""Minimal MCP gateway (streamable HTTP) -- stdlib only, works on Python 3.9+.

Open WebUI --(Bearer GATEWAY token, plain HTTP)--> this gateway
             --(upstream API key, HTTPS, pinned cert)--> upstream MCP

What it adds over talking to the upstream directly:
  * its own bearer token, so the upstream key never lives in Open WebUI
  * trust of the upstream's private-CA cert via SHA-256 pinning
  * a tool blocklist: blocked tools are hidden from tools/list and refused on tools/call
"""
import hashlib
import json
import os
import socket
import ssl
import sys
import hmac
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
CFG = json.loads((HERE / "config.json").read_text())

UP = urlparse(CFG["upstream_url"])
PIN = CFG["upstream_cert_sha256"].replace(":", "").lower()
BLOCKED = set(CFG.get("blocked_tools", []))


def _read_secret(env, filename):
    v = os.environ.get(env)
    if v:
        return v.strip()
    p = HERE / filename
    if p.exists():
        return p.read_text().strip()
    sys.exit(f"missing secret: set ${env} or create {p} (chmod 600)")


GATEWAY_TOKEN = _read_secret("GATEWAY_TOKEN", "gateway.token")
UPSTREAM_KEY = _read_secret("UPSTREAM_API_KEY", "upstream.key")


def upstream_conn():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # trust is established by the pin check below
    conn = HTTPSConnection(UP.hostname, UP.port or 443, timeout=60, context=ctx)
    conn.connect()
    der = conn.sock.getpeercert(binary_form=True)
    if hashlib.sha256(der).hexdigest() != PIN:
        conn.close()
        raise ssl.SSLError("upstream certificate does not match pinned fingerprint")
    return conn


def rpc_error(msg_id, code, text):
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}}


def filter_tools_list(msg):
    res = msg.get("result") if isinstance(msg, dict) else None
    if res and isinstance(res.get("tools"), list):
        res["tools"] = [t for t in res["tools"] if t.get("name") not in BLOCKED]
    return msg


def rewrite_body(raw, ctype):
    """Filter tools/list results inside a JSON or SSE response body."""
    try:
        if "text/event-stream" in ctype:
            out = []
            for line in raw.decode().split("\n"):
                if line.startswith("data:"):
                    try:
                        line = "data: " + json.dumps(filter_tools_list(json.loads(line[5:])))
                    except ValueError:
                        pass
                out.append(line)
            return "\n".join(out).encode()
        data = json.loads(raw)
        data = [filter_tools_list(m) for m in data] if isinstance(data, list) else filter_tools_list(data)
        return json.dumps(data).encode()
    except Exception:
        return raw


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "mcp-gateway/1.0"

    def log_message(self, fmt, *a):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % a))

    def _send(self, code, body=b"", headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, code, obj, headers=None):
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        self._send(code, json.dumps(obj).encode(), h)

    def _authed(self):
        got = self.headers.get("Authorization", "")
        return hmac.compare_digest(got, "Bearer " + GATEWAY_TOKEN)

    def do_GET(self):
        if self.path == "/healthz":
            return self._json(200, {"status": "ok"})
        if not self._authed():
            return self._json(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
        # No server-initiated SSE stream; allowed by the streamable HTTP spec.
        self._send(405, b"", {"Allow": "POST, DELETE"})

    def do_DELETE(self):
        self._forward("DELETE", b"")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self._forward("POST", self.rfile.read(n))

    def _forward(self, method, body):
        if not self._authed():
            return self._json(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
        if urlparse(self.path).path.rstrip("/") != "/mcp":
            return self._json(404, {"error": "not found; use /mcp"})

        if method == "POST":
            try:
                msgs = json.loads(body)
            except ValueError:
                return self._json(400, rpc_error(None, -32700, "parse error"))
            for m in (msgs if isinstance(msgs, list) else [msgs]):
                if m.get("method") == "tools/call" and m.get("params", {}).get("name") in BLOCKED:
                    name = m["params"]["name"]
                    self.log_message("BLOCKED tool call: %s", name)
                    return self._json(200, rpc_error(m.get("id"), -32601,
                                                     f"tool '{name}' is blocked by gateway policy"))

        h = {"Authorization": "Bearer " + UPSTREAM_KEY,
             "Accept": "application/json, text/event-stream"}
        if method == "POST":
            h["Content-Type"] = "application/json"
        for k in ("Mcp-Session-Id", "Mcp-Protocol-Version"):
            if self.headers.get(k):
                h[k] = self.headers[k]
        try:
            conn = upstream_conn()
            conn.request(method, UP.path or "/mcp", body=body or None, headers=h)
            r = conn.getresponse()
            raw = r.read()
            ctype = r.getheader("Content-Type", "")
            if raw and r.status == 200:
                raw = rewrite_body(raw, ctype)
            out = {"Content-Type": ctype} if ctype else {}
            if r.getheader("Mcp-Session-Id"):
                out["Mcp-Session-Id"] = r.getheader("Mcp-Session-Id")
            self._send(r.status, raw, out)
            conn.close()
        except (OSError, ssl.SSLError) as e:
            self.log_message("upstream error: %s", e)
            self._json(502, {"error": "upstream unreachable or untrusted", "detail": str(e)})


if __name__ == "__main__":
    srv = ThreadingHTTPServer((CFG.get("listen_host", "0.0.0.0"), CFG.get("listen_port", 9000)), Handler)
    print(f"gateway on :{srv.server_port} -> {CFG['upstream_url']}  (blocked: {sorted(BLOCKED)})", flush=True)
    srv.serve_forever()
