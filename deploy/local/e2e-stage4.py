#!/usr/bin/env python3
"""画面の API の通し確認。e2e-stage4.sh から呼ぶ。Keycloak に実際にログインして、権限と流れを確かめる。"""
import html
import http.cookiejar
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://localhost:18388"
PASSWORD = "yata-local-only"
failed = []


def check(name, ok, extra=""):
    print(("OK   " if ok else "NG   ") + name + ("" if ok else " " + str(extra)[:300]), flush=True)
    if not ok:
        failed.append(name)


class Lax(http.cookiejar.DefaultCookiePolicy):
    """手元は http なので、Secure の Cookie も送る (ブラウザは localhost では送る)。"""

    def return_ok_secure(self, cookie, request):
        return True


class User:
    def __init__(self, name):
        self.open = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(Lax()))).open
        page = self.open(BASE + "/").read().decode()
        action = html.unescape(re.search(r'<form[^>]*action="([^"]+)"', page).group(1))
        form = urllib.parse.urlencode({"username": name, "password": PASSWORD}).encode()
        self.open(action, form).read()

    def call(self, path, method="GET", body=None, csrf=True):
        headers = {"Content-Type": "application/json", "X-Requested-With": "JavaScript"}
        if csrf:
            headers["X-Yata"] = "1"
        data = None if body is None else json.dumps(body).encode()
        try:
            with self.open(urllib.request.Request(BASE + path, data, headers, method=method)) as r:
                text = r.read().decode()
                return r.status, json.loads(text) if text.startswith(("{", "[")) else text
        except urllib.error.HTTPError as e:
            text = e.read().decode()
            return e.code, json.loads(text) if text.startswith("{") else text

    def get(self, path):
        status, body = self.call(path)
        if status != 200:
            raise RuntimeError(f"{path}: {status} {body}")
        return body


def wait_job(user, job, limit=600):
    for _ in range(limit // 3):
        found = next(j for j in user.get("/api/jobs") if j["id"] == job)
        if found["status"] not in ("QUEUED", "RUNNING"):
            return found
        time.sleep(3)
    raise RuntimeError("実行が終わりません")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


for path in ("/", "/api/me", "/api/targets", "/app.js"):
    try:
        status = urllib.request.build_opener(NoRedirect).open(BASE + path).status
    except urllib.error.HTTPError as e:
        status = e.code
    check("ログインなしでは開けない " + path, status in (302, 401, 499), status)

admin, op, viewer = User("yata-admin1"), User("yata-op1"), User("yata-view1")
check("管理者の権限", admin.get("/api/me")["admin"] is True)
config = {"web": {"baseUrl": "http://localhost:18081", "startPath": "/orders", "maxMinutes": 3,
                  "screens": ["/unlinked"], "excludes": [{"pattern": "/logout", "reason": "ログアウトする"}],
                  "login": {"pageUrl": "http://localhost:18081/login", "usernameEnv": "YATA_SECRET_WEB_USER",
                            "passwordEnv": "YATA_SECRET_WEB_PASSWORD", "loggedInText": "ログイン中",
                            "checkPath": "/orders", "sessionCookie": "SID"}}}
target = {"name": "practice", "site": "shop", "environment": "検証", "config": config}
check("閲覧者は登録できない", viewer.call("/api/targets", "POST", target)[0] == 403)
check("担当サイトがなければ登録できない", op.call("/api/targets", "POST", target)[0] == 403)
for name in ("yata-op1", "yata-view1"):
    check("担当サイトの追加 " + name, admin.call("/api/admin/sites", "POST", {"username": name, "site": "shop"})[0] == 204)
check("X-Yata がない変更は拒む", op.call("/api/targets", "POST", target, csrf=False)[0] == 403)
for label, change in (("Yata の秘密の値は指定できない", {"passwordEnv": "YATA_DB_PASSWORD"}),
                      ("別のサイトのログイン画面は指定できない", {"pageUrl": "http://127.0.0.1:9/login"})):
    bad = json.loads(json.dumps(target))
    bad["config"]["web"]["login"].update(change)
    check(label, op.call("/api/targets", "POST", bad)[0] == 400)
bad = {**target, "config": {"web": {"baseUrl": "http://169.254.169.254"}}}
check("メタデータの宛先は登録できない", op.call("/api/targets", "POST", bad)[0] == 400)
bad = {**target, "config": {"kafka": {"configFile": "../../etc/passwd"}}}
check("フォルダーの外のファイルは指定できない", op.call("/api/targets", "POST", bad)[0] == 400)

check("診断担当の登録", op.call("/api/targets", "POST", target)[0] == 200)
check("承認前は実行できない", op.call("/api/targets/practice/jobs", "POST")[0] == 400)
check("診断担当は承認できない", op.call("/api/admin/targets/practice", "POST", {"approve": True})[0] == 403)
check("管理者の承認", admin.call("/api/admin/targets/practice", "POST", {"approve": True})[0] == 204)
token = op.get("/api/targets/practice")["ownership_token"]
check("閲覧者には設定と所有確認の値を見せない", "ownership_token" not in viewer.get("/api/targets/practice"))
# 対象の側に、所有確認の値を置く
subprocess.run(["bash", sys.argv[1], token], check=True)

status, job = op.call("/api/targets/practice/jobs", "POST")
check("実行の依頼", status == 200, job)
check("重ねて依頼できない", op.call("/api/targets/practice/jobs", "POST")[0] == 400)
done = wait_job(op, job["id"])
check("診断の完了", done["status"] == "DONE", done)
run = viewer.get(f"/api/runs/{done['run_id']}")
high = [f for f in run["findings"] if f["finding"]["severity"] == "HIGH"]
check("高の指摘がある", len(high) > 0, run["verdict"])
check("期限が付く", all(f["record"]["due"] for f in run["findings"]))
check("通知が出る", any(n["run_id"] == done["run_id"] for n in viewer.get("/api/notifications")))
status, page = viewer.call(f"/api/runs/{done['run_id']}/report.html")
check("レポート", status == 200 and "Yata Security Insight" in page and PASSWORD not in page)

with admin.open(BASE + f"/api/runs/{done['run_id']}/report.html") as r:
    csp = r.headers.get_all("Content-Security-Policy")
check("レポートだけはスタイルを許す", csp and all("unsafe-inline" in c for c in csp), csp)
with admin.open(BASE + "/") as r:
    csp = r.headers.get_all("Content-Security-Policy")
check("画面はスタイルを許さない", csp and not any("unsafe-inline" in c for c in csp), csp)

keys = [{"target": "practice", "engine": f["engine"], "fingerprint": f["finding"]["fingerprint"]} for f in high]
check("担当の記録", op.call("/api/findings", "PUT", {**keys[0], "assignee": "yata-op1"})[0] == 204)
check("閲覧者は担当を記録できない", viewer.call("/api/findings", "PUT", {**keys[0], "assignee": "x"})[0] == 403)
for key in keys:
    op.call("/api/exclusions", "POST", {**key, "reason": "試験用の番号", "expires": time.strftime("%Y-%m-%d")})
pending = admin.get("/api/admin/approvals")["exclusions"]
check("除外の申請", len(pending) == len(keys), pending)
check("診断担当は除外を承認できない", op.call(f"/api/admin/exclusions/{pending[0]['id']}", "POST",
                                           {"approve": True})[0] == 403)
for e in pending:
    admin.call(f"/api/admin/exclusions/{e['id']}", "POST", {"approve": True})

# 緊急停止: 実行中の診断を止め、コンテナを残さない
status, job = op.call("/api/targets/practice/jobs", "POST")
time.sleep(20)
check("緊急停止", admin.call("/api/admin/stop", "POST", {"stopped": True})[0] == 204)
stopped = wait_job(op, job["id"], 90)
check("実行が中止になる", stopped["status"] == "STOPPED" and stopped["run_id"] is None, stopped)
time.sleep(3)
left = subprocess.run(["podman", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout
check("診断のコンテナが残らない", "yata-zap-" not in left, left)
check("停止中は依頼できない", op.call("/api/targets/practice/jobs", "POST")[0] == 400)
admin.call("/api/admin/stop", "POST", {"stopped": False})

# 定期実行: 1分後の予定を入れる
at = time.strftime("%H:%M", time.localtime(time.time() + 70))
check("定期実行の登録", op.call("/api/schedules", "POST", {"target": "practice", "weekday": None, "time": at})[0] == 204)
scheduled = None
for _ in range(60):
    scheduled = next((j for j in op.get("/api/jobs") if j["requested_by"] == "定期実行"), None)
    if scheduled:
        break
    time.sleep(3)
check("予定の時刻に実行される", scheduled is not None)
if scheduled:
    done = wait_job(op, scheduled["id"])
    check("定期実行の完了", done["status"] == "DONE", done)
    run = op.get(f"/api/runs/{done['run_id']}")
    check("承認した除外を件数に入れない", run["verdict"]["severityCounts"]["HIGH"] == 0, run["verdict"])
    check("除外を理由に残す", any("承認された除外" in r for r in run["verdict"]["reasons"]))
    check("2回目は継続の指摘", any(f["diff"] == "continuing" for f in run["findings"]))

actions = {a["action"] for a in admin.get("/api/admin/audit")}
check("操作の記録", {"対象の登録", "対象の承認", "実行", "除外の承認", "緊急停止", "定期実行の登録"} <= actions, actions)
check("管理者以外は操作の記録を見られない", op.call("/api/admin/audit")[0] == 403)
check("状態", admin.get("/api/admin/status")["engines"][0]["engine"] == "zap")
admin.call("/api/admin/sites/yata-view1/shop", "DELETE")
check("担当を外すと見られない", viewer.call("/api/targets/practice")[0] == 404
      and viewer.call(f"/api/runs/{done['run_id']}")[0] == 404)
print("NG: " + ", ".join(failed) if failed else "OK")
sys.exit(1 if failed else 0)
