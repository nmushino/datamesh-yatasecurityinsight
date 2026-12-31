#!/usr/bin/env python3
"""ダミーを、手元の Yata に対象として登録し、所有確認の値をダミーに渡す。dummy.sh から呼ぶ。

何度実行しても同じ結果になる。--scan を付けると、診断して結果を表示する。
"""
import html, http.cookiejar, json, pathlib, re, sys, time, urllib.error, urllib.parse, urllib.request

BASE = "http://localhost:" + sys.argv[1]
SCAN = "--scan" in sys.argv
KIND = sys.argv[3] if len(sys.argv) > 3 and not sys.argv[3].startswith("--") else "web"
PASSWORD = "yata-local-only"


class Lax(http.cookiejar.DefaultCookiePolicy):
    def return_ok_secure(self, cookie, request):
        return True


opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(Lax()))).open
page = opener(BASE + "/").read().decode()
form = re.search(r'<form[^>]*action="([^"]+)"', page)
if form:   # ログインを外しているときは、ログインの画面が出ない
    opener(html.unescape(form.group(1)),
           urllib.parse.urlencode({"username": "yata-admin1", "password": PASSWORD}).encode()).read()


def call(path, method="GET", body=None):
    headers = {"Content-Type": "application/json", "X-Requested-With": "JavaScript", "X-Yata": "1"}
    data = None if body is None else json.dumps(body).encode()
    try:
        with opener(urllib.request.Request(BASE + path, data, headers, method=method)) as r:
            text = r.read().decode()
    except urllib.error.HTTPError as e:
        sys.exit(f"{path}: {e.code} {e.read().decode()[:300]}")
    return json.loads(text) if text.startswith(("{", "[")) else text




if not SCAN:
    # 対象の定義は、アプリの側 (DummyApi.java) にある。画面の「ダミーを登録」と同じ
    for name in call("/api/admin/dummy", "POST", {"kind": KIND}):
        print(f"登録: {name}")
else:
    for name in sorted(t["name"] for t in call("/api/targets") if t.get("site") == "dummy"):
        job = call(f"/api/targets/{name}/jobs", "POST")["id"]
        while True:
            found = next(j for j in call("/api/jobs") if j["id"] == job)
            if found["status"] not in ("QUEUED", "RUNNING"):
                break
            time.sleep(5)
        if found["status"] != "DONE":
            print(f"{name}: {found['status']} {found.get('message')}", flush=True)
            continue
        run = call(f"/api/runs/{found['run_id']}")
        checks = run["verdict"]["checks"]
        # 前回から直った指摘は、数に入れない
        found_now = [x["finding"] for x in run["findings"] if x.get("diff") != "resolved"]
        print(f"{name}: {run.get('outcome')} 指摘 {len(found_now)}",
              {c["id"]: c["status"] for c in checks if c["status"] != "PASSED"}, flush=True)
        for x in found_now:
            print("    ", x.get("severity"), x.get("checkId"), x.get("location"))
