#!/usr/bin/env bash
# Yata の診断を試すダミーを起動・停止する。先に deploy/podman.sh up をしておく。
#   deploy/dummy.sh up [web|data|kafka|image|quarkus|all]   起動して、Yata に対象として登録する (既定は web)
#       web    画面の診断の練習用 (5つ)
#       data   Postgres、Iceberg、MCP サーバの「弱点あり」と「直した形」(6つ)
#       kafka  試験用の Kafka。deploy/dummy.sh up kafka [構成] で、ミスの入れ方を選ぶ (既定は read-all)
#       image  試験用のレジストリと、調べるイメージ
#       quarkus  画面の弱点と古い部品を持つ Quarkus アプリ (画面と部品の両方を診断する)
#   deploy/dummy.sh scan   登録したダミーを順に診断して、結果を表示する
#   deploy/dummy.sh down   すべて停止する (Yata の対象と結果は残る)
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -f deploy/local.env ]; then
  set -a; . deploy/local.env; set +a
fi
PORT="${YATA_PORT:-8400}"
POD=yata-dummy
IMAGE=registry.access.redhat.com/ubi9/python-312:latest
KAFKA_DEMO_IMAGE=docker.io/apache/kafka-native:4.2.0
WORK="$PWD/deploy/local/work"
DATA="$WORK/dummy"
FILES="${YATA_FILES_DIR:-$WORK/files}"

register() { python3 -I dummy/register.py "$PORT" "$DATA" "$@"; }

# このスクリプトで起動した Python のサーバだけを止める
stop_server() {
  local pid
  [[ -f "$DATA/$1.pid" ]] || return 0
  pid=$(cat "$DATA/$1.pid")
  if ps -p "$pid" -o command= | grep -q "$2"; then kill "$pid"; fi
  command rm -f "$DATA/$1.pid"
}

start_server() { # 名前 スクリプト 引数...
  local name=$1 script=$2; shift 2
  stop_server "$name" "$script"
  nohup python3 -I "$script" "$@" > "$DATA/$name.log" 2>&1 < /dev/null &
  echo $! > "$DATA/$name.pid"
  sleep 1
  ps -p "$(cat "$DATA/$name.pid")" >/dev/null || { echo "$name を起動できません (ポートが使われていないか確かめてください)" >&2; cat "$DATA/$name.log" >&2; exit 1; }
}

up_web() {
  podman pod rm -f "$POD" >/dev/null 2>&1 || true
  local ports=(-p 127.0.0.1:18580:18580) p
  for p in 18501 18502 18503 18504 18505 18520; do ports+=(-p "127.0.0.1:$p:$p"); done
  podman pod create --name "$POD" "${ports[@]}" >/dev/null
  podman run -d --pod "$POD" --name yata-dummy-idp \
    -v "$PWD/dummy/keycloak/realm.json:/opt/keycloak/data/import/dummy-realm.json:ro" \
    quay.io/keycloak/keycloak:26.8.2 start-dev --import-realm --http-port=18580 >/dev/null
  python3 -I -c 'import json
for p in json.load(open("dummy/patterns.json")): print(p["name"], p["port"], p["bad"], p["login"], p["spa"])' |
  while read -r name port bad login spa; do
    podman run -d --pod "$POD" --name "yata-$name" -e NAME="$name" -e PORT="$port" -e BAD="$bad" -e LOGIN="$login" \
      -e SPA="$spa" -e PYTHONUNBUFFERED=1 -v "$PWD/dummy/site/app.py:/app.py:ro" -v "$DATA:/data:ro" \
      "$IMAGE" python3 -I /app.py >/dev/null < /dev/null
  done
  for _ in $(seq 120); do curl -fs http://localhost:18580/realms/dummy >/dev/null 2>&1 && break; sleep 2; done
  register web
}

up_data() {
  register data   # 所有確認の値を先に受け取る
  local n=0 v
  for v in bad fixed; do
    start_server "iceberg-$v" dummy/iceberg.py $((18510 + n)) "$v" "$DATA/dummy-iceberg-$v.token"
    start_server "mcp-$v" dummy/mcp.py $((18506 + n)) "$v" "$DATA/dummy-mcp-$v.token"
    n=$((n + 1))
  done
  deploy/dummy-db.sh up "$(cat "$DATA/dummy-pg-bad.token")" "$(cat "$DATA/dummy-pg-fixed.token")"
}

up_kafka() { # 構成
  local variant=${1:-read-all}
  [[ $variant =~ ^(clean|no-auth|read-all|dlq|admin-open|weak-config|default-allow)$ ]] \
    || { echo "構成は clean、no-auth、read-all、dlq、admin-open、weak-config、default-allow です" >&2; exit 1; }
  ls kafka-probe/target/test-classes >/dev/null 2>&1 || { echo "先に deploy/podman.sh up を実行してください" >&2; exit 1; }
  podman rm -f yata-e2e-kafka yata-e2e-registry >/dev/null 2>&1 || true
  # 通し確認の仕組みで Kafka とスキーマレジストリを作り、残しておく
  KEEP=1 SKIP_BUILD=1 deploy/local/e2e.sh "$variant"
  mkdir -p "$FILES"
  command cp -f "$WORK/probe.json" "$WORK/incompatible.avsc" "$FILES/"
  command rm -rf "$FILES/certs"
  command cp -R "$WORK/certs" "$FILES/certs"
  register kafka
}

up_image() {
  mkdir -p "$DATA/image"
  podman image exists "$KAFKA_DEMO_IMAGE" || podman pull "$KAFKA_DEMO_IMAGE" >/dev/null
  command rm -f "$DATA/image/demo.tar"
  podman save --format oci-archive -o "$DATA/image/demo.tar" "$KAFKA_DEMO_IMAGE" >/dev/null
  start_server registry deploy/local/registry.py 15055 signed="$DATA/image/demo.tar"
  local digest=""
  for _ in $(seq 60); do
    digest=$(awk '$1 == "signed" {print $2}' "$DATA/registry.log")
    [[ -n $digest ]] && break
    sleep 1
  done
  [[ -n $digest ]] || { echo "レジストリを起動できません" >&2; exit 1; }
  register image
}

up_quarkus() {
  mvn -o -q -B -f dummy/quarkus/pom.xml clean package
  podman build -q --pull=never -t localhost/yata-dummy-quarkus dummy/quarkus < /dev/null >/dev/null
  mkdir -p "$DATA/quarkus"
  command rm -f "$DATA/quarkus/app.tar"
  podman save --format oci-archive -o "$DATA/quarkus/app.tar" localhost/yata-dummy-quarkus >/dev/null
  start_server quarkus-registry deploy/local/registry.py 15056 quarkus="$DATA/quarkus/app.tar"
  for _ in $(seq 60); do grep -q '^quarkus sha256:' "$DATA/quarkus-registry.log" && break; sleep 1; done
  register quarkus   # 所有確認の値を先に受け取る
  podman rm -f yata-dummy-quarkus >/dev/null 2>&1 || true
  podman run -d --name yata-dummy-quarkus -p 127.0.0.1:18530:18530 -v "$DATA:/data:ro" \
    localhost/yata-dummy-quarkus >/dev/null < /dev/null
}

mkdir -p "$DATA"; chmod 755 "$DATA"
case "${1:-up}" in
  up)
    case "${2:-web}" in
      web) up_web ;;
      data) up_data ;;
      kafka) up_kafka "${3:-}" ;;
      image) up_image ;;
      quarkus) up_quarkus ;;
      all) up_web; up_data; up_kafka; up_image; up_quarkus ;;
      *) echo "使い方: $0 up [web|data|kafka|image|quarkus|all]" >&2; exit 1 ;;
    esac
    ;;
  scan) register --scan ;;
  down)
    podman pod rm -f "$POD" >/dev/null 2>&1 || true
    deploy/dummy-db.sh down
    podman rm -f yata-e2e-kafka yata-e2e-registry >/dev/null 2>&1 || true
    for v in bad fixed; do stop_server "iceberg-$v" dummy/iceberg.py; stop_server "mcp-$v" dummy/mcp.py; done
    stop_server registry deploy/local/registry.py
    stop_server quarkus-registry deploy/local/registry.py
    podman rm -f yata-dummy-quarkus >/dev/null 2>&1 || true
    ;;
  *) echo "使い方: $0 up [web|data|kafka|image|quarkus|all] | scan | down" >&2; exit 1 ;;
esac
