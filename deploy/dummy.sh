#!/usr/bin/env bash
# Yata の診断を試すダミーを起動・停止する。先に deploy/podman.sh up をしておく。
#   deploy/dummy.sh up     起動して、Yata に対象として登録する
#   deploy/dummy.sh scan   登録した5つを順に診断して、結果を表示する
#   deploy/dummy.sh down   停止する (Yata の対象と結果は残る)
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -f deploy/local.env ]; then
  set -a; . deploy/local.env; set +a
fi
PORT="${YATA_PORT:-8400}"
POD=yata-dummy
IMAGE=registry.access.redhat.com/ubi9/python-312:latest
DATA="$PWD/deploy/local/work/dummy"

register() { python3 -I dummy/register.py "$PORT" "$DATA" "$@"; }

case "${1:-up}" in
  up)
    mkdir -p "$DATA"; chmod 755 "$DATA"
    podman pod rm -f "$POD" >/dev/null 2>&1 || true
    ports=(-p 127.0.0.1:18580:18580)
    for p in 18501 18502 18503 18504 18505; do ports+=(-p "127.0.0.1:$p:$p"); done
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
    register
    ;;
  scan) register --scan ;;
  down) podman pod rm -f "$POD" ;;
  *) echo "使い方: $0 up|scan|down" >&2; exit 1 ;;
esac
