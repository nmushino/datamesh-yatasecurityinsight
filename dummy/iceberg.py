#!/usr/bin/env python3
"""Yata の Iceberg の試験を試すダミーのカタログ。手元で試すためだけのもの。参照 (GET) だけに答える。

使い方: python3 -I dummy/iceberg.py ポート bad|fixed 所有確認の値のファイル
"""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, BAD, TOKEN_FILE = int(sys.argv[1]), sys.argv[2] == "bad", sys.argv[3]
USERS = {"Bearer yata-local-user": "user", "Bearer yata-local-admin": "admin"}   # ダミーだけの値


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, value=None):
        data = json.dumps(value or {}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        sent = self.headers.get("Authorization")
        role = USERS.get(sent)
        if role is None and not (BAD and sent is None):
            return self.reply(401)
        if self.path == "/v1/namespaces":
            return self.reply(200, {"namespaces": [["sales"]]})
        if self.path == "/v1/namespaces/sales/tables":
            return self.reply(200, {"identifiers": [{"namespace": ["sales"], "name": n} for n in ("orders", "customers")]})
        if self.path == "/v1/namespaces/sales":
            with open(TOKEN_FILE) as f:
                return self.reply(200, {"namespace": ["sales"], "properties": {"yata-scan-allowed": f.read().strip()}})
        if self.path in ("/v1/namespaces/sales/tables/orders", "/v1/namespaces/sales/tables/customers"):
            if not BAD and self.path.endswith("customers") and role != "admin":
                return self.reply(403)
            config = {"s3.secret-access-key": "dummy-only"} if BAD else {}
            return self.reply(200, {"metadata": {}, "config": config})
        self.reply(404)


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
