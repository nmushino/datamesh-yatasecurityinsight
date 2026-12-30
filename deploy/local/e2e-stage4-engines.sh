#!/usr/bin/env bash
# 画面の API から、イメージと Kafka の対象を実行する通し確認。
# 先に e2e-stage2.sh (署名するイメージのアーカイブを作る) を実行しておく。Kafka は e2e.sh で起動して、そのまま使う。
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/deploy/local/work/stage4-engines"
DB=yata-e2e-db UIKC=yata-ui-kc
PASS=yata-local-only
SERVER= REG=
cleanup() {
  [[ -n $SERVER ]] && kill "$SERVER" 2>/dev/null || true
  [[ -n $REG ]] && kill "$REG" 2>/dev/null || true
  podman rm -f "$DB" "$UIKC" yata-e2e-kafka yata-e2e-registry yata-e2e-keycloak >/dev/null 2>&1 || true
}
trap cleanup EXIT
cd "$ROOT"
[[ -f deploy/local/work/stage2/signed.tar ]] || { echo "先に deploy/local/e2e-stage2.sh を実行してください"; exit 1; }
# ミスのない Kafka を起動したままにする
KEEP=1 KAFKA_IMAGE=docker.io/apache/kafka:4.2.0 SCRAM=1 OAUTH=0 bash deploy/local/e2e.sh clean
rm -rf "$WORK"; mkdir -p "$WORK/realm" "$WORK/files"
cp deploy/local/work/probe.json "$WORK/files/probe.json"
cp -R deploy/local/work/certs "$WORK/files/certs"
cp deploy/local/work/incompatible.avsc "$WORK/files/"

python3 -I deploy/local/registry.py 15055 signed=deploy/local/work/stage2/signed.tar > "$WORK/registry.txt" 2>&1 &
REG=$!
for _ in $(seq 60); do curl -fs http://127.0.0.1:15055/v2/ >/dev/null 2>&1 && break; sleep 1; done
kill -0 "$REG"
ref="localhost:15055/signed@$(awk '$1 == "signed" {print $2}' "$WORK/registry.txt")"
COSIGN_PASSWORD=$PASS cosign generate-key-pair --output-key-prefix "$WORK/files/test" >/dev/null 2>&1
cosign signing-config create --out "$WORK/signing-config.json"
COSIGN_PASSWORD=$PASS cosign sign --key "$WORK/files/test.key" --signing-config "$WORK/signing-config.json" -y "$ref" >/dev/null 2>&1

python3 -I deploy/local/ui-realm.py 18388 > "$WORK/realm/yata-realm.json"; chmod -R a+rX "$WORK/realm"
podman run -d --name "$DB" -p 127.0.0.1:15433:5432 -e POSTGRES_USER=yata -e POSTGRES_DB=yata \
  -e POSTGRES_PASSWORD="$PASS" docker.io/library/postgres:16-alpine >/dev/null
podman run -d --name "$UIKC" -p 127.0.0.1:18280:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD=$PASS -v "$WORK/realm/yata-realm.json:/opt/keycloak/data/import/yata-realm.json:ro" \
  quay.io/keycloak/keycloak:26.8.2 start-dev --import-realm >/dev/null
for _ in $(seq 120); do curl -fs http://localhost:18280/realms/yata >/dev/null 2>&1 && break; sleep 2; done
for _ in $(seq 60); do podman exec "$DB" pg_isready -h 127.0.0.1 -U yata >/dev/null 2>&1 && break; sleep 1; done
YATA_HTTP_PORT=18388 YATA_MODE=local YATA_TRIVY_OFFLINE=true YATA_COSIGN_TLOG=false YATA_FILES_DIR="$WORK/files" \
  YATA_PASSWORD=$PASS YATA_DB_URL=jdbc:postgresql://localhost:15433/yata YATA_DB_USER=yata YATA_DB_PASSWORD=$PASS \
  YATA_OIDC_ISSUER=http://localhost:18280/realms/yata YATA_OIDC_CLIENT_SECRET=$PASS \
  java -jar app/target/quarkus-app/quarkus-run.jar serve > "$WORK/server.log" 2>&1 &
SERVER=$!
for _ in $(seq 60); do curl -s -o /dev/null http://localhost:18388/ && break; sleep 1; done

python3 -I - "$ROOT/deploy/local/e2e-stage4.py" "$ref" <<'PY'
import sys
# 段階4の確認の、ログインと呼び出しの部分だけを使う
source = open(sys.argv[1]).read()
exec(source[:source.index("class NoRedirect")])
ref = sys.argv[2]
admin = User("yata-admin1")
for name, config, engines in (
        ("image", {"image": {"ref": ref, "publicKey": "test.pub"}}, {"trivy", "cosign"}),
        ("kafka", {"kafka": {"configFile": "probe.json"}}, {"kafka-probe"})):
    check(name + " の登録", admin.call("/api/targets", "POST", {"name": name, "site": "shop", "environment": "検証",
                                                          "config": config})[0] == 200)
    status, job = admin.call(f"/api/targets/{name}/jobs", "POST")
    done = wait_job(admin, job["id"])
    check(name + " の完了", done["status"] == "DONE", done)
    if done["status"] != "DONE":
        continue
    run = admin.get(f"/api/runs/{done['run_id']}")
    check(name + " のエンジン", {r["engine"] for r in run["results"]} == engines, run["results"])
    statuses = {c["id"]: c["status"] for c in run["verdict"]["checks"]}
    check(name + " の確認が実行できた", not any(s in ("ERROR", "NOT_RUN") for i, s in statuses.items()
                                        if i.startswith("KAFKA") or i == "IMAGE-SIGNATURE"), statuses)
    if name == "image":
        check("署名を確かめた", statuses.get("IMAGE-SIGNATURE") == "PASSED", statuses)
        parts = admin.get("/api/components")
        check("部品の画面に出る", len(parts) > 0 or not run["findings"], len(parts))
    else:
        check("Kafka は指摘なし", run["findings"] == [], run["findings"])
print("NG: " + ", ".join(failed) if failed else "OK")
sys.exit(1 if failed else 0)
PY
