#!/usr/bin/env python3
"""ダミーを、手元の Yata に対象として登録し、所有確認の値をダミーに渡す。dummy.sh から呼ぶ。

何度実行しても同じ結果になる。--scan を付けると、診断して結果を表示する。
"""
import html, http.cookiejar, json, pathlib, re, sys, time, urllib.error, urllib.parse, urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
BASE = "http://localhost:" + sys.argv[1]
DATA = pathlib.Path(sys.argv[2])
SCAN = "--scan" in sys.argv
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


patterns = json.loads((ROOT / "patterns.json").read_text())
known = {t["name"] for t in call("/api/targets")}
for p in patterns:
    url = f"http://localhost:{p['port']}"
    web = {"baseUrl": url, "startPath": "/", "maxMinutes": 3, "screens": [],
           "excludes": [{"pattern": "/logout", "reason": "ログアウトする"}]}
    if p["login"] != "none":
        web["login"] = {"pageUrl": url + "/", "usernameEnv": "YATA_SECRET_DUMMY_USER",
                        "passwordEnv": "YATA_SECRET_DUMMY_PASSWORD", "loggedInText": "ログイン中", "checkPath": "/"}
    if p["name"] not in known:
        call("/api/targets", "POST", {"name": p["name"], "site": "dummy", "environment": "検証", "config": {"web": web}})
    detail = call("/api/targets/" + p["name"])
    token = detail.get("ownershipToken") or detail.get("ownership_token") or detail.get("token")
    if not token:
        sys.exit(f"所有確認の値がありません: {sorted(detail)}")
    (DATA / f"{p['name']}.token").write_text(token)
    print(f"登録: {p['name']}  {url}  ({p['expect']})")

if SCAN:
    for p in patterns:
        job = call(f"/api/targets/{p['name']}/jobs", "POST")["id"]
        while True:
            found = next(j for j in call("/api/jobs") if j["id"] == job)
            if found["status"] not in ("QUEUED", "RUNNING"):
                break
            time.sleep(5)
        if found["status"] != "DONE":
            print(f"{p['name']}: {found['status']} {found.get('message')}", flush=True)
            continue
        run = call(f"/api/runs/{found['run_id']}")
        checks = run["verdict"]["checks"]
        print(f"{p['name']}: {run['verdict'].get('status')} 指摘 {len(run['findings'])}",
              {c["id"]: c["status"] for c in checks if c["status"] != "PASSED"}, flush=True)
        for f in run["findings"]:
            print("    ", f.get("severity"), f.get("checkId") or f.get("check_id"), f.get("location"))
