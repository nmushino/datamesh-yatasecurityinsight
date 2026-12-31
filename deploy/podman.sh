#!/usr/bin/env bash
# Yata Security Insight を手元で動かす。
#   deploy/podman.sh up     ビルドして起動  (画面: http://localhost:8400)。起動中なら起動し直す
#   deploy/podman.sh down   停止 (データは残る)
# DB と Keycloak は Podman の 1 つの Pod で動かす。Yata 本体は、診断で podman と trivy を呼ぶので、この Mac で動かす。
# 使える環境変数:
#   YATA_PORT       手元のポート (既定 8400)
#   YATA_SECRET_*   対象のログインに使う値。起動した時の値を使う
# 毎回指定しない場合は、deploy/local.env に書く (例: deploy/local.env.example)
set -euo pipefail
cd "$(dirname "$0")/.."
POD=yata
if [ -f deploy/local.env ]; then
  set -a; . deploy/local.env; set +a
fi
PORT="${YATA_PORT:-8400}"
PASS=yata-local-only   # 手元の試験用。外に公開する環境では使わない
# AI の評価に使う手元のモデル (Ollama の既定の接続先)
export YATA_SECRET_DUMMY_MCP_USER=yata-local-user YATA_SECRET_DUMMY_MCP_ADMIN=yata-local-admin
export YATA_SECRET_DUMMY_DB_USER=shop_app YATA_SECRET_DUMMY_DB_ADMIN=shop_admin YATA_SECRET_DUMMY_DB_PASSWORD=yata-local-only
export YATA_SECRET_DUMMY_LIMIT_USER=yata-limit-test
export YATA_SECRET_DUMMY_ADMIN_USER=yata-scan-admin YATA_SECRET_DUMMY_ADMIN_PASSWORD=yata-local-only
export YATA_AI_MODEL="${YATA_AI_MODEL:-gemma4:12b-it-q4_K_M}"
# 練習用の Kafka (deploy/dummy.sh up kafka) の鍵のパスワード。ダミーだけで使える
export YATA_PASSWORD="${YATA_PASSWORD:-$PASS}"
# ダミー (deploy/dummy.sh) にログインするための値。ダミーだけで使える
export YATA_SECRET_DUMMY_USER="${YATA_SECRET_DUMMY_USER:-yata-scan}"
export YATA_SECRET_DUMMY_PASSWORD="${YATA_SECRET_DUMMY_PASSWORD:-$PASS}"
# ワンタイムパスワードのダミー (dummy-totp) の秘密の値。公開の例の値
export YATA_SECRET_DUMMY_TOTP="${YATA_SECRET_DUMMY_TOTP:-JBSWY3DPEHPK3PXP}"
WORK="$PWD/deploy/local/work/run"

stop_app() {
  if [ -f "$WORK/pid" ] && ps -p "$(cat "$WORK/pid")" -o command= | grep -q 'quarkus-run.jar serve'; then
    kill "$(cat "$WORK/pid")"
    while ps -p "$(cat "$WORK/pid")" >/dev/null 2>&1; do sleep 1; done
  fi
  rm -f "$WORK/pid"
}

case "${1:-up}" in
  up)
    mvn -o -q -B clean package
    stop_app
    mkdir -p "$WORK/realm" deploy/local/work/files
    python3 -I deploy/local/ui-realm.py "$PORT" > "$WORK/realm/yata-realm.json"
    chmod -R a+rX "$WORK/realm"
    podman pod rm -f "$POD" >/dev/null 2>&1 || true
    # 手元からだけ使えるように 127.0.0.1 で公開する
    podman pod create --name "$POD" -p 127.0.0.1:18400:8080 -p 127.0.0.1:15400:5432 >/dev/null
    podman run -d --pod "$POD" --name yata-db -v yata-db-data:/var/lib/postgresql/data \
      -e POSTGRES_USER=yata -e POSTGRES_DB=yata -e POSTGRES_PASSWORD=$PASS docker.io/library/postgres:16-alpine >/dev/null
    podman run -d --pod "$POD" --name yata-keycloak -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
      -e KC_BOOTSTRAP_ADMIN_PASSWORD=$PASS -v "$WORK/realm/yata-realm.json:/opt/keycloak/data/import/yata-realm.json:ro" \
      quay.io/keycloak/keycloak:26.8.2 start-dev --import-realm >/dev/null
    for _ in $(seq 120); do curl -fs http://localhost:18400/realms/yata >/dev/null 2>&1 && break; sleep 2; done
    for _ in $(seq 60); do podman exec yata-db pg_isready -h 127.0.0.1 -U yata >/dev/null 2>&1 && break; sleep 1; done
    YATA_DUMMY_HOME="$PWD" YATA_HTTP_PORT=$PORT YATA_PUBLIC_URL=http://localhost:$PORT YATA_MODE=local \
      YATA_DB_URL=jdbc:postgresql://localhost:15400/yata YATA_DB_USER=yata YATA_DB_PASSWORD=$PASS \
      YATA_OIDC_ISSUER=http://localhost:18400/realms/yata YATA_OIDC_CLIENT_SECRET=$PASS \
      YATA_OIDC_CI_CLIENTS="${YATA_OIDC_CI_CLIENTS-yata-ci}" \
      YATA_ZAP_NETWORK="${YATA_ZAP_NETWORK:-host}" YATA_FILES_DIR="${YATA_FILES_DIR:-$PWD/deploy/local/work/files}" \
      YATA_ZAP_ADDONS="${YATA_ZAP_ADDONS:-$PWD/deploy/local/work/zap-addons}" \
      YATA_ZAP_VERSIONS_URL="${YATA_ZAP_VERSIONS_URL-https://raw.githubusercontent.com/zaproxy/zap-admin/master/ZapVersions-2.17.xml}" \
      YATA_ZAP_RELEASE_URL="${YATA_ZAP_RELEASE_URL-https://hub.docker.com/v2/repositories/zaproxy/zap-stable/tags/latest}" \
      nohup java -jar app/target/quarkus-app/quarkus-run.jar serve > "$WORK/server.log" 2>&1 < /dev/null &
    echo $! > "$WORK/pid"
    for _ in $(seq 60); do
      grep -q '画面を起動しました' "$WORK/server.log" && break
      ps -p "$(cat "$WORK/pid")" >/dev/null 2>&1 || break; sleep 1
    done
    grep -q '画面を起動しました' "$WORK/server.log" || { tail -20 "$WORK/server.log" >&2; exit 1; }
    echo "Yata Security Insight: http://localhost:${PORT}"
    ;;
  down)
    stop_app
    podman pod rm -f "$POD"
    ;;
  *)
    echo "使い方: $0 up|down" >&2
    exit 1
    ;;
esac
