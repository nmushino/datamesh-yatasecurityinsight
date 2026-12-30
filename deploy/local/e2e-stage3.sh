#!/usr/bin/env bash
# 画面の診断の通し確認。Keycloak でログインする練習用アプリを、弱点ありと直した後の2つの形で診断する。
# 7項目が不合格と合格に分かれること、画面の割合が測れること、送信とログアウトをしていないことを見る。
# Podman を使う。コンテナは Podman の仮想マシンのネットワーク (host) に置くので、手元にポートは公開しない。
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/deploy/local/work/stage3"
PRACTICE="$ROOT/deploy/local/practice"
DB=yata-e2e-db KC=yata-web-kc APP=yata-web-app
PASS=yata-local-only   # 手元の使い捨ての利用者、クライアント、DB のためだけの値
ZAP_IMAGE=docker.io/zaproxy/zap-stable:latest
export YATA_MODE=local YATA_ZAP_NETWORK=host
export YATA_DB_URL=jdbc:postgresql://localhost:15433/yata YATA_DB_USER=yata YATA_DB_PASSWORD=$PASS
export PRACTICE_USER=yata-scan PRACTICE_PASSWORD=$PASS

cleanup() { [[ -n ${KEEP:-} ]] || podman rm -f "$DB" "$KC" "$APP" >/dev/null 2>&1 || true; }
trap cleanup EXIT

yata() { java -jar "$ROOT/app/target/quarkus-app/quarkus-run.jar" "$@"; }

app() { # bad か fixed
  podman rm -f "$APP" >/dev/null 2>&1 || true
  podman run -d --name "$APP" --network host -e CLIENT_SECRET=$PASS -e OWNER_TOKEN=yata-owner-local -e VARIANT="$1" \
    -e PYTHONUNBUFFERED=1 -v "$PRACTICE/app.py:/app.py:ro" --entrypoint python3 "$ZAP_IMAGE" -I /app.py >/dev/null
}

config() { # 名前 印の値 登録する画面
  cat > "$WORK/$1.json" <<JSON
{"baseUrl": "http://localhost:18081", "ownershipToken": "$2", "startPath": "/orders", "maxMinutes": 3,
 "login": {"pageUrl": "http://localhost:18081/login", "usernameEnv": "PRACTICE_USER", "passwordEnv": "PRACTICE_PASSWORD",
           "loggedInText": "ログイン中", "checkPath": "/orders", "sessionCookie": "SID"},
 "screens": [$3],
 "excludes": [{"pattern": "/logout", "reason": "ログアウトする", "approvedBy": "local-test"}]}
JSON
}

scan() { # 名前
  yata scan-web --target practice --config "$WORK/$1.json" --out "$WORK/result-$1.json" >/dev/null
  local code=0
  yata evaluate --target "practice-$1" --kind web --result "$WORK/result-$1.json" --report "$WORK/$1" >"$WORK/$1.txt" || code=$?
  if (( code > 2 )); then cat "$WORK/$1.txt"; exit "$code"; fi
  python3 -I - "$WORK/result-$1.json" "$1" "$(head -1 "$WORK/$1.txt")" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
failed = [c["id"] for c in r["checks"] if c["status"] == "FAILED"]
errors = sorted({c["reason"] for c in r["checks"] if c["status"] == "ERROR"})
c = r["coverage"]
print(sys.argv[2], "|", sys.argv[3], "| 画面", "%d/%d %s" % (c["examined"], c["total"], c["missed"]) if c else "-")
print("  不合格:", failed, "| エラー:", errors)
PY
}

expect() { # 名前 python の条件
  python3 -I -c 'import json, sys
r = json.load(open(sys.argv[1]))
status = {c["id"]: c["status"] for c in r["checks"]}
coverage = r["coverage"]
main = [s for i, s in status.items() if i != "WEB-OTHER"]
sys.exit(0 if eval(sys.argv[2]) else 1)' "$WORK/result-$1.json" "$2" || { echo "NG   $1"; failed=1; }
}

cd "$ROOT"
mvn -o -q -B package >/dev/null
rm -rf "$WORK"; mkdir -p "$WORK"
podman rm -f "$DB" "$KC" "$APP" >/dev/null 2>&1 || true
podman run -d --name "$DB" -p 127.0.0.1:15433:5432 -e POSTGRES_USER=yata -e POSTGRES_DB=yata \
  -e POSTGRES_PASSWORD="$PASS" docker.io/library/postgres:16-alpine >/dev/null
podman run -d --name "$KC" --network host -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=$PASS \
  -v "$PRACTICE/realm.json:/opt/keycloak/data/import/practice-realm.json:ro" quay.io/keycloak/keycloak:26.8.2 \
  start-dev --import-realm --http-port=18180 --http-host=127.0.0.1 --http-management-port=19000 >/dev/null
app bad
for _ in $(seq 120); do
  podman exec "$APP" curl -fs http://localhost:18180/realms/practice >/dev/null 2>&1 && break; sleep 1
done

failed=0
ALL='len(main) == 7 and all(s == "%s" for s in main)'

config bad yata-owner-local '"/unlinked", "/gone"'
scan bad
expect bad "${ALL//%s/FAILED} and coverage['missed'] == ['/gone', '/spa#ghost']"
# 表示した後にだけ現れるリンクの画面と、リンクのない登録した画面も開く
expect bad "{'screen:/spa#sales', 'screen:/spa#stock', 'screen:/spa#detail/{id}', 'screen:/unlinked'} <= set(r['scope'])"
# # の画面からだけ呼ぶ API の指摘も出る
expect bad "any(f['location'] == 'web:///api/data' and f['checkId'] == 'WEB-PII' for f in r['findings'])"
if podman logs "$APP" 2>&1 | grep -E '^(POST|LOGOUT)'; then echo "NG   送信かログアウトをした"; failed=1; fi

config wrong-owner another-owner-token ''
scan wrong-owner
expect wrong-owner "${ALL//%s/ERROR}"

app fixed
config fixed yata-owner-local ''
scan fixed
expect fixed "${ALL//%s/PASSED} and coverage['examined'] == coverage['total']"
# 直した後は、不合格の理由が残らない。ZAP のイメージが14日以上古い場合の理由だけは残る
if grep '^- ' "$WORK/fixed.txt" | grep -vE 'ルールが14日以上古い|手元モード'; then echo "NG   fixed の合否"; failed=1; fi
if podman logs "$APP" 2>&1 | grep -E '^(POST|LOGOUT)'; then echo "NG   送信かログアウトをした"; failed=1; fi

(( failed == 0 )) && echo OK
exit $failed
