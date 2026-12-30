#!/usr/bin/env bash
# 段階2の通し確認。同じイメージと同じ Kafka の結果を3回判定して、合否が同じかを見る。
# 次に、ミスのある Kafka の結果と直した後の結果を順に判定して、指摘が「解消」になるかを見る。
# 最後に、署名あり、署名なし、鍵が違う場合の署名の確認を見る。署名なしは、部品を調べたイメージと違うので ERROR になる。
# 先に deploy/local/e2e.sh を実行して、work/result-*.json を作っておく。Trivy、cosign、Podman を使う。
# 使い方: deploy/local/e2e-stage2.sh [署名するイメージ [署名しないイメージ]]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/deploy/local/work/stage2"
DB=yata-e2e-db
IMAGE=${1:-docker.io/apache/kafka-native:4.2.0}
UNSIGNED_IMAGE=${2:-docker.io/apache/kafka-native:4.1.0}
export YATA_MODE=local YATA_TRIVY_OFFLINE=true
export YATA_DB_URL=jdbc:postgresql://localhost:15433/yata YATA_DB_USER=yata
export YATA_DB_PASSWORD=yata-local-only   # 手元の使い捨ての DB のためだけの値

REG=
cleanup() {
  podman rm -f "$DB" >/dev/null 2>&1 || true
  if [[ -n $REG ]]; then kill "$REG" 2>/dev/null || true; fi
}
trap cleanup EXIT

yata() { java -jar "$ROOT/app/target/quarkus-app/quarkus-run.jar" "$@"; }

cd "$ROOT"
mvn -o -q -B package >/dev/null
for f in clean dlq; do
  [[ -f deploy/local/work/result-$f.json ]] || { echo "先に deploy/local/e2e.sh を実行してください"; exit 1; }
done
rm -rf "$WORK"; mkdir -p "$WORK"
cleanup
podman run -d --name "$DB" -p 127.0.0.1:15433:5432 -e POSTGRES_USER=yata -e POSTGRES_DB=yata \
  -e POSTGRES_PASSWORD="$YATA_DB_PASSWORD" docker.io/library/postgres:16-alpine >/dev/null
for _ in $(seq 60); do
  podman exec "$DB" pg_isready -h 127.0.0.1 -U yata >/dev/null 2>&1 && break; sleep 1
done
podman save -o "$WORK/image.tar" "$IMAGE"

evaluate() { # 対象 種類 レポート名 結果...
  local target=$1 kind=$2 name=$3; shift 3
  local args=() f
  for f in "$@"; do args+=(--result "$f"); done
  local code=0
  yata evaluate --target "$target" --kind "$kind" "${args[@]}" --report "$WORK/$name" >"$WORK/$name.txt" || code=$?
  if (( code > 2 )); then cat "$WORK/$name.txt"; exit "$code"; fi
}

summary() { # レポート名
  python3 -I - "$WORK/$1/report.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
v, f = r["verdict"], r["findings"]
print(v["outcome"], v["severityCounts"],
      " ".join("%s=%d" % (k, len(f[k])) for k in ("added", "continuing", "resolved", "unconfirmed")))
PY
}

echo "=== 同じ対象を3回"
for i in 1 2 3; do
  yata scan-image --target demo --input "$WORK/image.tar" --out "$WORK/trivy-$i.json" >/dev/null
  evaluate demo image,kafka run-$i "$WORK/trivy-$i.json" deploy/local/work/result-clean.json
  echo "$i 回目: $(summary run-$i)"
done
cat "$WORK/run-3.txt"
same=$(for i in 1 2 3; do head -1 "$WORK/run-$i.txt"; done | sort -u | wc -l | tr -d ' ')

echo "=== ミスのある Kafka の後に、直した Kafka"
evaluate queue kafka before deploy/local/work/result-dlq.json
echo "直す前: $(summary before)"
evaluate queue kafka after deploy/local/work/result-clean.json
echo "直した後: $(summary after)"

echo "=== 署名"
# 試験用のレジストリと鍵を使い、公開の記録サーバーには何も送らない
podman save --format oci-archive -o "$WORK/signed.tar" "$IMAGE"
podman save --format oci-archive -o "$WORK/unsigned.tar" "$UNSIGNED_IMAGE"
python3 -I deploy/local/registry.py 15055 signed="$WORK/signed.tar" unsigned="$WORK/unsigned.tar" >"$WORK/registry.txt" &
REG=$!
for _ in $(seq 60); do curl -fs http://127.0.0.1:15055/v2/ >/dev/null 2>&1 && break; sleep 1; done
kill -0 "$REG"   # ポートが使われていて起動できなかった場合は、ここで止める
ref() { echo "localhost:15055/$1@$(awk -v n="$1" '$1 == n {print $2}' "$WORK/registry.txt")"; }
export COSIGN_PASSWORD=$YATA_DB_PASSWORD YATA_COSIGN_TLOG=false
cosign generate-key-pair --output-key-prefix "$WORK/test" >/dev/null 2>&1
cosign generate-key-pair --output-key-prefix "$WORK/other" >/dev/null 2>&1
cosign signing-config create --out "$WORK/signing-config.json"
cosign sign --key "$WORK/test.key" --signing-config "$WORK/signing-config.json" -y "$(ref signed)" >/dev/null 2>&1
yata scan-image --target sig --image "$(ref signed)" --out "$WORK/scan-signed.json" >/dev/null

signature() { # 名前 イメージ 鍵
  yata verify-signature --target sig --image "$2" --key "$WORK/$3.pub" --out "$WORK/$1.json" >/dev/null
  evaluate "sig-$1" image "$1" "$WORK/scan-signed.json" "$WORK/$1.json"
  python3 -I -c 'import json, sys
checks = json.load(open(sys.argv[1]))["verdict"]["checks"]
print(next(c["status"] for c in checks if c["id"] == "IMAGE-SIGNATURE"))' "$WORK/$1/report.json"
}
signed=$(signature signed "$(ref signed)" test)
unsigned=$(signature unsigned "$(ref unsigned)" test)
wrongkey=$(signature wrongkey "$(ref signed)" other)
echo "署名あり: $signed / 署名なし: $unsigned / 鍵が違う: $wrongkey"

if [[ $same == 1 && $(summary before) == *added=1* && $(summary after) == *resolved=1*
      && $signed == PASSED && $unsigned == ERROR && $wrongkey == FAILED ]]; then
  echo OK
else
  echo NG; exit 1
fi
