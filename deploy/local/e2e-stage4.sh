#!/usr/bin/env bash
# 画面 (段階4) の通し確認。Yata の画面を起動し、Keycloak でログインして、権限、実行、除外、緊急停止、定期実行を確かめる。
# 診断する相手は段階3の練習用アプリ。KEEP=1 なら終了後も起動したままにする (ブラウザで画面を見るため)。
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/deploy/local/work/stage4"
PRACTICE="$ROOT/deploy/local/practice"
DB=yata-e2e-db KC=yata-web-kc APP=yata-web-app UIKC=yata-ui-kc
PASS=yata-local-only   # 手元の使い捨ての利用者、クライアント、DB のためだけの値
ZAP_IMAGE=docker.io/zaproxy/zap-stable:latest

cleanup() {
  [[ -n ${KEEP:-} ]] && return 0
  [[ -n ${SERVER:-} ]] && kill "$SERVER" 2>/dev/null || true
  [[ -n ${HOOK:-} ]] && kill "$HOOK" 2>/dev/null || true
  podman rm -f "$DB" "$KC" "$APP" "$UIKC" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cd "$ROOT"
mvn -o -q -B package >/dev/null
rm -rf "$WORK"; mkdir -p "$WORK/realm"
python3 -I deploy/local/ui-realm.py 18388 > "$WORK/realm/yata-realm.json"
chmod -R a+rX "$WORK/realm"

cat > "$WORK/app.sh" <<SH
# 所有確認の値を受け取って、練習用アプリを起動する
set -e
podman rm -f $APP >/dev/null 2>&1 || true
podman run -d --name $APP --network host -e CLIENT_SECRET=$PASS -e OWNER_TOKEN="\$1" -e VARIANT=bad \
  -e PYTHONUNBUFFERED=1 -v "$PRACTICE/app.py:/app.py:ro" --entrypoint python3 $ZAP_IMAGE -I /app.py >/dev/null
for _ in \$(seq 120); do
  podman exec $APP curl -fs http://localhost:18180/realms/practice >/dev/null 2>&1 && break; sleep 1
done
SH

podman rm -f "$DB" "$KC" "$APP" "$UIKC" >/dev/null 2>&1 || true
podman run -d --name "$DB" -p 127.0.0.1:15433:5432 -e POSTGRES_USER=yata -e POSTGRES_DB=yata \
  -e POSTGRES_PASSWORD="$PASS" docker.io/library/postgres:16-alpine >/dev/null
# 練習用アプリのログイン (仮想マシンの中) と、Yata のログイン (手元) の Keycloak
podman run -d --name "$KC" --network host -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=$PASS \
  -v "$PRACTICE/realm.json:/opt/keycloak/data/import/practice-realm.json:ro" quay.io/keycloak/keycloak:26.8.2 \
  start-dev --import-realm --http-port=18180 --http-host=127.0.0.1 --http-management-port=19000 >/dev/null
podman run -d --name "$UIKC" -p 127.0.0.1:18280:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD=$PASS -v "$WORK/realm/yata-realm.json:/opt/keycloak/data/import/yata-realm.json:ro" \
  quay.io/keycloak/keycloak:26.8.2 start-dev --import-realm >/dev/null
for _ in $(seq 120); do curl -fs http://localhost:18280/realms/yata >/dev/null 2>&1 && break; sleep 2; done
for _ in $(seq 60); do podman exec "$DB" pg_isready -h 127.0.0.1 -U yata >/dev/null 2>&1 && break; sleep 1; done

# 通知の受け口の代わり
python3 -I -c '
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        print(self.rfile.read(int(self.headers["Content-Length"])).decode("unicode_escape"), flush=True)
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 18399), H).serve_forever()' > "$WORK/webhook.txt" 2>&1 &
HOOK=$!

YATA_HTTP_PORT=18388 YATA_PUBLIC_URL=http://localhost:18388 YATA_MODE=local YATA_ZAP_NETWORK=host YATA_DB_URL=jdbc:postgresql://localhost:15433/yata YATA_DB_USER=yata \
  YATA_DB_PASSWORD=$PASS YATA_OIDC_ISSUER=http://localhost:18280/realms/yata YATA_OIDC_CLIENT_SECRET=$PASS \
  YATA_SECRET_WEB_USER=yata-scan YATA_SECRET_WEB_PASSWORD=$PASS YATA_WEBHOOK_URL=http://127.0.0.1:18399/hook \
  nohup java -jar app/target/quarkus-app/quarkus-run.jar serve > "$WORK/server.log" 2>&1 &
SERVER=$!
echo "$SERVER $HOOK" > "$WORK/pids"
for _ in $(seq 60); do curl -s -o /dev/null http://localhost:18388/ && break; sleep 1; done

code=0
python3 -I deploy/local/e2e-stage4.py "$WORK/app.sh" || code=$?
grep -q 'Yata practice:' "$WORK/webhook.txt" || { echo "NG   通知が外に送られていない"; code=1; }
if grep -q "$PASS" "$WORK/webhook.txt" "$WORK/server.log"; then echo "NG   記録に秘密の値がある"; code=1; fi
exit $code
