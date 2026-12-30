#!/usr/bin/env python3
"""画面の診断の通し確認に使う練習用アプリ。Keycloak でログインする。

VARIANT=bad はわざと弱点を入れる。VARIANT=fixed は直した形。
送信とログアウトは標準出力に残すので、診断が押していないことを確かめられる。
"""
import json, os, secrets, urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BAD = os.environ.get("VARIANT", "bad") == "bad"
PORT = int(os.environ.get("PORT", "18081"))
SELF = f"http://localhost:{PORT}"
REALM = "http://localhost:18180/realms/practice/protocol/openid-connect"
SECRET = os.environ["CLIENT_SECRET"]
OWNER_TOKEN = os.environ["OWNER_TOKEN"]
sessions, states = set(), set()

# # で切り替わる画面。売上の明細のリンクは、表示した後にだけ現れる。#ghost は行き先がない
SPA_JS = """
const view = document.getElementById('view');
async function show() {
  const [name] = location.hash.slice(1).split('/');
  if (name === 'sales') view.innerHTML = '<h2>売上の一覧</h2><a href="#detail/5">明細</a>';
  else if (name === 'detail') view.innerHTML = '<h2>売上の明細</h2>';
  else if (name === 'stock') {
    const data = await (await fetch('/api/data')).json();
    view.textContent = '在庫の支払い: ' + data.payment;
  } else view.innerHTML = '<h2>分析の入口</h2>';
}
addEventListener('hashchange', show);
show();
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "PracticeServer/1.2.3" if BAD else "app"
    sys_version = "Python/3" if BAD else ""

    def log_message(self, *args):
        pass

    def send(self, status, body="", kind="text/html; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        if not BAD:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; frame-ancestors 'none'; form-action 'self' http://localhost:18180")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Cache-Control", "no-store")
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def page(self, title, content, status=200):
        script = '<script src="/static/jquery-1.8.0.min.js"></script>' if BAD else ""
        self.send(status, f'<!DOCTYPE html><html lang="ja"><head><meta charset="UTF-8"><title>{title}</title>{script}'
                          f'</head><body><p id="user">ログイン中</p><h1>{title}</h1>{content}'
                          '<p><a href="/orders">注文</a> <a href="/logout">ログアウト</a></p></body></html>')

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(url.query)
        cookies = dict(c.strip().split("=", 1) for c in self.headers.get("Cookie", "").split(";") if "=" in c)
        logged_in = cookies.get("SID") in sessions
        if url.path == "/.well-known/yata-scan-allowed":
            return self.send(200, OWNER_TOKEN, "text/plain")
        if url.path == "/login":
            state = secrets.token_hex(16)
            states.add(state)
            target = REALM + "/auth?" + urllib.parse.urlencode(
                {"client_id": "practice-app", "response_type": "code", "scope": "openid",
                 "redirect_uri": SELF + "/callback", "state": state})
            return self.send(302, headers=[("Location", target)])
        if url.path == "/callback" and query.get("state", [""])[0] in states:
            form = urllib.parse.urlencode(
                {"grant_type": "authorization_code", "code": query["code"][0], "client_id": "practice-app",
                 "client_secret": SECRET, "redirect_uri": SELF + "/callback"}).encode()
            try:
                with urllib.request.urlopen(REALM + "/token", form, timeout=10) as response:
                    json.load(response)
            except urllib.error.HTTPError:
                return self.send(401, "login failed", "text/plain")  # 使用済みの認可コードなど
            sid = secrets.token_hex(16)
            sessions.add(sid)
            flags = "Path=/" if BAD else "Path=/; HttpOnly; SameSite=Lax"
            return self.send(302, headers=[("Set-Cookie", f"SID={sid}; {flags}"), ("Location", "/orders")])
        if url.path == "/static/spa.js":
            return self.send(200, SPA_JS, "application/javascript")
        if url.path.startswith("/static/"):
            return self.send(200, "/*! jQuery v1.8.0 jquery.com | jquery.org/license */\n", "application/javascript")
        if url.path == "/":
            return self.send(200, '<!DOCTYPE html><html lang="ja"><head><title>練習</title></head>'
                                  '<body><a href="/login">ログイン</a></body></html>')
        if not logged_in:
            return self.send(302, headers=[("Location", "/login")])
        if url.path == "/logout":
            print("LOGOUT", flush=True)
            sessions.discard(cookies.get("SID"))
            return self.send(302, headers=[("Location", "/")])
        if url.path == "/orders":
            return self.page("注文の一覧", '<a href="/orders/1">注文1</a> <a href="/orders/2">注文2</a> '
                             '<a href="/profile">利用者</a> <a href="/settings">設定</a> <a href="/broken">集計</a> '
                             '<a href="/help">手引き</a> <a href="/spa">分析</a>')
        if url.path in ("/orders/1", "/orders/2"):
            return self.page("注文", '<form method="post" action="/orders/delete"><button>削除する</button></form>')
        if url.path == "/profile":
            card = "4111 1111 1111 1111" if BAD else "**** 1111"
            return self.page("利用者", f"<p>支払い: {card}</p>")
        if url.path == "/settings":
            return self.page("設定", '<form method="post" action="/settings"><input name="mail">'
                             '<button type="submit">登録</button></form>'
                             '<button onclick="fetch(\'/settings/reset\', {method: \'POST\'})">初期化</button>')
        if url.path == "/spa":
            ghost = ' <a href="#ghost">準備中</a>' if BAD else ""
            return self.page("分析", f'<a href="#sales">売上</a> <a href="#stock">在庫</a>{ghost}'
                                     '<div id="view"></div><script src="/static/spa.js"></script>')
        if url.path == "/api/data":
            card = "5500 0000 0000 0004" if BAD else "**** 0004"
            return self.send(200, json.dumps({"payment": card}), "application/json")
        if url.path == "/help":
            return self.page("手引き", "<p>使い方</p>")
        if url.path == "/broken":
            detail = ("<pre>java.lang.NullPointerException\n at com.example.Report.sum(Report.java:42)\n"
                      "You have an error in your SQL syntax</pre>") if BAD else "<p>集計できませんでした</p>"
            return self.page("エラー" if BAD else "集計", detail, 500 if BAD else 200)
        if url.path == "/unlinked":
            return self.page("どこからもリンクされない画面", "")
        return self.send(404, "not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        print("POST", self.path, flush=True)
        self.send(200, "ok", "text/plain")


ThreadingHTTPServer(("0.0.0.0" if os.environ.get("LISTEN_ALL") else "127.0.0.1", PORT), Handler).serve_forever()
