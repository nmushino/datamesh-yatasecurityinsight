#!/usr/bin/env python3
"""ダミーを、手元の Yata に対象として登録し、所有確認の値をダミーに渡す。dummy.sh から呼ぶ。

何度実行しても同じ結果になる。--scan を付けると、診断して結果を表示する。
"""
import html, http.cookiejar, json, pathlib, re, sys, time, urllib.error, urllib.parse, urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
BASE = "http://localhost:" + sys.argv[1]
DATA = pathlib.Path(sys.argv[2])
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




def secret(name):
    return "YATA_SECRET_DUMMY_" + name


def data_targets():
    """データ基盤の練習用。弱点ありと直した形の組。"""
    db_roles = [{"name": n, "userEnv": secret(u), "passwordEnv": secret("DB_PASSWORD")}
                for n, u in (("一般", "DB_USER"), ("管理者", "DB_ADMIN"))]
    tables = [{"name": "public.orders", "pii": False, "read": ["一般", "管理者"], "write": ["管理者"]},
              {"name": "public.customers", "pii": True, "read": ["管理者"], "write": ["管理者"]}]
    tokens = [{"name": n, "tokenEnv": secret("MCP_" + u)} for n, u in (("管理者", "ADMIN"), ("一般", "USER"))]
    cold = [{"name": "sales.orders", "pii": False, "read": ["一般", "管理者"]},
            {"name": "sales.customers", "pii": True, "read": ["管理者"]}]
    tools = [{"name": "search_orders", "allow": ["一般", "管理者"]}, {"name": "delete_order", "allow": ["管理者"]}]
    for suffix, step in (("bad", 0), ("fixed", 1)):
        yield f"dummy-pg-{suffix}", {"postgres": {"host": "localhost", "port": 18508 + step, "database": "shop",
                                                 "roles": db_roles, "tables": tables}}
        yield f"dummy-iceberg-{suffix}", {"iceberg": {"baseUrl": f"http://localhost:{18510 + step}",
                                                     "namespace": "sales", "roles": tokens, "tables": cold}}
        yield f"dummy-mcp-{suffix}", {"mcp": {"baseUrl": f"http://localhost:{18506 + step}", "path": "/mcp",
                                             "roles": tokens[::-1], "tools": tools}}


def web_targets():
    for p in json.loads((ROOT / "patterns.json").read_text()):
        url = f"http://localhost:{p['port']}"
        web = {"baseUrl": url, "startPath": "/", "maxMinutes": 3, "screens": [],
               "excludes": [{"pattern": "/logout", "reason": "ログアウトする"}]}
        if p["login"] != "none":
            web["login"] = {"pageUrl": url + "/", "usernameEnv": secret("USER"),
                            "passwordEnv": secret("PASSWORD"), "loggedInText": "ログイン中", "checkPath": "/"}
        yield p["name"], {"web": web}


def register(name, config):
    if name not in known:
        call("/api/targets", "POST", {"name": name, "site": "dummy", "environment": "検証", "config": config})
    detail = call("/api/targets/" + name)
    token = detail.get("ownershipToken") or detail.get("ownership_token") or detail.get("token")
    if not token:
        sys.exit(f"所有確認の値がありません: {sorted(detail)}")
    (DATA / f"{name}.token").write_text(token)
    # イメージは中身が変わると参照も変わる。登録済みの対象は書き換えられない
    if "image" in config and detail.get("config", {}).get("image", {}).get("ref") != config["image"]["ref"]:
        print(f"注意: {name} は前のイメージのままです。画面で削除してから、もう一度実行してください")
    print(f"登録: {name}")


known = {t["name"] for t in call("/api/targets")}

if not SCAN:
    if KIND == "web":
        for name, config in web_targets():
            register(name, config)
    elif KIND == "data":
        for name, config in data_targets():
            register(name, config)
    elif KIND == "kafka":
        register("dummy-kafka", {"kafka": {"configFile": "probe.json"}})
    elif KIND == "image":
        register("dummy-image", {"image": {"ref": sys.argv[4]}})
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
