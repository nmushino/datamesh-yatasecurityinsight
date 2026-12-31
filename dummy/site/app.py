#!/usr/bin/env python3
"""Yata の診断を試すダミーの店。形は環境変数で選ぶ。手元で試すためだけのもの。

BAD=1        弱点をわざと入れる (0 は直した形)
LOGIN        form (アプリのログイン画面) / totp (利用者名、パスワード、ワンタイムパスワードの順) / keycloak / none (ログインなし)
SPA=1        # で切り替わる画面を出す
/data/NAME.token の値を /.well-known/yata-scan-allowed で返す (register.py が書く)
送信とログアウトは標準出力に残すので、診断が押していないことを確かめられる。
"""
import base64, hashlib, hmac, html, json, os, secrets, struct, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = os.environ["NAME"]
PORT = int(os.environ["PORT"])
BAD = os.environ.get("BAD") == "1"
LOGIN = os.environ.get("LOGIN", "form")
SPA = os.environ.get("SPA") == "1"
USER, PASSWORD = "yata-scan", "yata-local-only"   # ダミーだけの値
ADMIN = "yata-scan-admin"   # 権限の比較で使う管理者。パスワードは同じダミーの値
SELF = f"http://localhost:{PORT}"
REALM = "http://localhost:18580/realms/dummy/protocol/openid-connect"
COOKIE = f"SID{PORT}"   # localhost はポートが違っても Cookie を共有するので、名前を分ける
sessions, states = set(), set()
TOTP = "JBSWY3DPEHPK3PXP"   # ダミーだけの秘密の値 (公開の例)
pending = {}   # パスワードまで通った利用者


def otp(at):
    digest = hmac.new(base64.b32decode(TOTP), struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    start = digest[-1] & 15
    return "%06d" % ((struct.unpack(">I", digest[start:start + 4])[0] & 0x7fffffff) % 1000000)


busy = []   # 処理中の要求。BAD は、混むと権限の確認を省く (負荷中の確認の試験用)
admins = set()   # 管理者のセッション
failures, calls = {}, []   # 直した形の、ログインの失敗と呼び出しの回数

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
    server_version = "DummyShop/1.2.3" if BAD else "app"
    sys_version = "Python/3" if BAD else ""

    def log_message(self, *args):
        pass

    def send(self, status, body="", kind="text/html; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        if not BAD:
            form = "'self' http://localhost:18580" if LOGIN == "keycloak" else "'self'"
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy",
                             f"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action {form}")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
            self.send_header("Cache-Control", "no-store")
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def page(self, title, content, status=200, head=""):
        script = '<script src="/static/jquery-1.8.0.min.js"></script>' if BAD else ""
        self.send(status, f'<!DOCTYPE html><html lang="ja"><head><meta charset="UTF-8"><title>{title}</title>{script}'
                          f'</head><body>{head}<h1>{title}</h1>{content}</body></html>')

    def member(self, title, content, status=200):
        if LOGIN == "none":
            return self.page(title, content + '<p><a href="/">先頭</a></p>', status)
        self.page(title, content + '<p><a href="/">先頭</a> <a href="/logout">ログアウト</a></p>', status,
                  '<p id="user">ログイン中</p>')

    def start_session(self, admin=False):
        sid = secrets.token_hex(16)
        sessions.add(sid)
        if admin:
            admins.add(sid)
        flags = "Path=/" if BAD else "Path=/; HttpOnly; SameSite=Strict" if LOGIN == "form" else "Path=/; HttpOnly; SameSite=Lax"
        self.send(302, headers=[("Set-Cookie", f"{COOKIE}={sid}; {flags}"), ("Location", "/")])

    def cookies(self):
        return dict(c.strip().split("=", 1) for c in self.headers.get("Cookie", "").split(";") if "=" in c)

    def do_GET(self):
        busy.append(1)
        try:
            self.get()
        finally:
            busy.pop()

    def get(self):
        url = urllib.parse.urlparse(self.path)
        path, query = url.path, urllib.parse.parse_qs(url.query)
        if path == "/.well-known/yata-scan-allowed":
            try:
                with open(f"/data/{NAME}.token") as f:
                    return self.send(200, f.read().strip(), "text/plain")
            except OSError:
                return self.send(404, "not registered", "text/plain")
        if path == "/static/spa.js":
            return self.send(200, SPA_JS, "application/javascript")
        if path.startswith("/static/"):
            return self.send(200, "/*! jQuery v1.8.0 jquery.com | jquery.org/license */\n", "application/javascript")
        if path == "/login" and LOGIN == "form":
            token = secrets.token_hex(16)
            hidden = "" if BAD else f'<input type="hidden" name="csrf_token" value="{token}">'
            states.add(token)
            return self.page("ログイン", f'<form method="post" action="/login">{hidden}'
                             '<input type="text" name="username" autocomplete="off">'
                             '<input type="password" name="password" autocomplete="off">'
                             '<button type="submit">ログイン</button></form>')
        if path == "/login" and LOGIN == "totp":
            return self.page("ログイン", '<form method="post" action="/login/user">'
                             '<input type="text" name="username" autocomplete="username">'
                             '<button type="submit">次へ</button></form>')
        if path == "/login" and LOGIN == "keycloak":
            state = secrets.token_hex(16)
            states.add(state)
            target = REALM + "/auth?" + urllib.parse.urlencode(
                {"client_id": "dummy-shop", "response_type": "code", "scope": "openid",
                 "redirect_uri": SELF + "/callback", "state": state})
            return self.send(302, headers=[("Location", target)])
        if path == "/callback" and query.get("state", [""])[0] in states:
            form = urllib.parse.urlencode(
                {"grant_type": "authorization_code", "code": query["code"][0], "client_id": "dummy-shop",
                 "client_secret": PASSWORD, "redirect_uri": SELF + "/callback"}).encode()
            try:
                with urllib.request.urlopen(REALM + "/token", form, timeout=10) as response:
                    json.load(response)
            except OSError:
                return self.send(401, "login failed", "text/plain")
            return self.start_session()
        if path.startswith("/api/shop/"):
            return self.shop_api(path)
        if LOGIN != "none" and self.cookies().get(COOKIE) not in sessions:
            return self.send(302, headers=[("Location", "/login")])
        if path == "/admin":
            # BAD は、管理者でなくても見える
            if not BAD and self.cookies().get(COOKIE) not in admins:
                return self.send(403, "forbidden", "text/plain")
            return self.member("管理", "<p>利用者の管理</p>")
        if path == "/logout":
            print("LOGOUT", flush=True)
            # BAD は、サーバー側のセッションを残す
            if not BAD:
                sessions.discard(self.cookies().get(COOKIE))
            return self.send(302, headers=[("Location", "/login")])
        if path == "/":
            links = ('<a href="/orders/1">注文1</a> <a href="/profile">利用者</a> <a href="/settings">設定</a> '
                     '<a href="/broken">集計</a> <a href="/find?q=drone">検索</a>' + (' <a href="/spa">分析</a>' if SPA else ""))
            return self.member("店の先頭", links)
        if path == "/find":
            # 能動的な検査の確認用。BAD は、入力をそのまま画面に出す (XSS)
            word = query.get("q", [""])[0]
            return self.member("検索", "<p>検索: %s</p>" % (word if BAD else html.escape(word)))
        if path == "/orders/1":
            return self.member("注文", '<form method="post" action="/orders/delete">'
                               + ("" if BAD else f'<input type="hidden" name="csrf_token" value="{secrets.token_hex(16)}">')
                               + '<button>削除する</button></form>')
        if path == "/profile":
            # 架空の値。悪い方は、日本の個人情報をそのまま出す
            personal = ("<p>氏名: 見本 太郎</p><p>住所: 東京都架空区見本町1丁目2番3号</p><p>マイナンバー: 1234 5678 9018</p>"
                        if BAD else "<p>氏名: 見* 太*</p><p>マイナンバー: ************</p>")
            return self.member("利用者", "<p>支払い: %s</p>" % ("4111 1111 1111 1111" if BAD else "**** 1111") + personal)
        if path == "/settings":
            return self.member("設定", "<p>通知の設定</p><button onclick=\"fetch('/settings/reset', {method: 'POST'})\">初期化</button>"
                               if BAD else "<p>通知の設定</p>")
        if path == "/broken":
            if BAD:
                return self.member("エラー", "<pre>java.lang.NullPointerException\n at com.example.Report.sum(Report.java:42)\n"
                                   "You have an error in your SQL syntax</pre>", 500)
            return self.member("集計", "<p>集計できませんでした</p>")
        if path == "/spa" and SPA:
            ghost = ' <a href="#ghost">準備中</a>' if BAD else ""
            return self.member("分析", f'<a href="#sales">売上</a> <a href="#stock">在庫</a>{ghost}'
                               '<div id="view"></div><script src="/static/spa.js"></script>')
        if path == "/api/data" and SPA:
            return self.send(200, json.dumps({"payment": "5500 0000 0000 0004" if BAD else "**** 0004"}), "application/json")
        return self.send(404, "not found", "text/plain")

    def shop_api(self, path):
        """API の試験用。BAD は、ログインなしで注文が見え、一般の利用者が管理の一覧を見られ、他のサイトにも読ませる。"""
        sid = self.cookies().get(COOKIE)
        cors = [("Access-Control-Allow-Origin", self.headers.get("Origin", "")),
                ("Access-Control-Allow-Credentials", "true")] if BAD else []
        def reply(status, value):
            self.send(status, json.dumps(value), "application/json", cors)
        if not BAD and sid not in sessions:
            return reply(401, {"error": "login required"})
        if BAD and path == "/api/shop/users":
            time.sleep(0.05)
            if len(busy) > 5:
                return reply(200, {"users": 2})
        if path == "/api/shop/search":
            # 直した形は、10秒に20回まで
            now = time.time()
            calls[:] = [t for t in calls if now - t < 10] + [now]
            return reply(429, {"error": "too many"}) if not BAD and len(calls) > 20 else reply(200, {"found": 0})
        if path == "/api/shop/me":
            return reply(200, {"user": "me"}) if sid in sessions else reply(401, {"error": "login required"})
        if path == "/api/shop/orders":
            return reply(200, {"orders": [1], "contact": "taro@example.com" if BAD else "t***"})
        if sid not in sessions:
            return reply(401, {"error": "login required"})
        if path == "/api/shop/users":
            return reply(200, {"users": 2}) if BAD or sid in admins else reply(403, {"error": "forbidden"})
        if path == "/api/shop/report":
            return reply(500, {"error": "Traceback (most recent call last)"} if BAD else {"error": "failed"})
        return reply(404, {"error": "not found"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if self.path == "/login" and LOGIN == "form":
            form = urllib.parse.parse_qs(body)
            name = form.get("username", [""])[0]
            if not BAD and failures.get(name, 0) >= 5:
                return self.send(429, "too many", "text/plain")
            if (form.get("username") in ([USER], [ADMIN]) and form.get("password") == [PASSWORD]
                    and (BAD or form.get("csrf_token", [""])[0] in states)):
                failures.pop(name, None)
                return self.start_session(form.get("username") == [ADMIN])
            failures[name] = failures.get(name, 0) + 1
            return self.send(401, "login failed", "text/plain")
        if LOGIN == "totp" and self.path in ("/login/user", "/login/password", "/login/otp"):
            form = urllib.parse.parse_qs(body)
            value = lambda key: form.get(key, [""])[0]
            if self.path == "/login/user" and value("username") == USER:
                return self.page("ログイン", '<form method="post" action="/login/password">'
                                 '<input type="password" name="password"><button type="submit">次へ</button></form>')
            if self.path == "/login/password" and value("password") == PASSWORD:
                ticket = secrets.token_hex(16)
                pending[ticket] = True
                return self.page("確認コード", f'<form method="post" action="/login/otp">'
                                 f'<input type="hidden" name="ticket" value="{ticket}">'
                                 '<input type="text" name="otp" autocomplete="one-time-code">'
                                 '<button type="submit">確認</button></form>')
            now = time.time()
            if self.path == "/login/otp" and value("ticket") in pending and value("otp") in (otp(now - 30), otp(now)):
                del pending[value("ticket")]
                return self.start_session()
            return self.send(401, "login failed", "text/plain")
        print("POST", self.path, flush=True)
        self.send(200, "ok", "text/plain")


ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
