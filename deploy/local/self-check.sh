#!/usr/bin/env bash
# Yata の画面を Yata で診断する。所有確認のファイルは、診断用に写したソースにだけ足す。
# 画面は Podman の仮想マシンの中で動かすので、手元にポートは公開しない (DB だけ 127.0.0.1:15433)。
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/deploy/local/work/self"
DB=yata-e2e-db KC=yata-web-kc APP=yata-self
PASS=yata-local-only
cleanup() { podman rm -f "$DB" "$KC" "$APP" >/dev/null 2>&1 || true; }
trap cleanup EXIT

rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/realm"
cp -R "$ROOT/pom.xml" "$ROOT/model" "$ROOT/kafka-probe" "$ROOT/app" "$WORK/src/"
mkdir -p "$WORK/src/app/src/main/resources/META-INF/resources/.well-known"
printf 'yata-owner-self' > "$WORK/src/app/src/main/resources/META-INF/resources/.well-known/yata-scan-allowed"
(cd "$WORK/src" && mvn -o -q -B clean package -DskipTests >/dev/null)
(cd "$ROOT" && mvn -o -q -B package >/dev/null)
python3 -I "$ROOT/deploy/local/ui-realm.py" 18081 > "$WORK/realm/yata-realm.json"
chmod -R a+rX "$WORK/realm" "$WORK/src/app/target/quarkus-app"

cleanup
podman run -d --name "$DB" -p 127.0.0.1:15433:5432 -e POSTGRES_USER=yata -e POSTGRES_DB=yata \
  -e POSTGRES_PASSWORD="$PASS" docker.io/library/postgres:16-alpine >/dev/null
podman run -d --name "$KC" --network host -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=$PASS \
  -v "$WORK/realm/yata-realm.json:/opt/keycloak/data/import/yata-realm.json:ro" quay.io/keycloak/keycloak:26.8.2 \
  start-dev --import-realm --http-port=18180 --http-host=127.0.0.1 --http-management-port=19000 >/dev/null
for _ in $(seq 120); do
  podman exec "$KC" bash -c 'exec 3<>/dev/tcp/127.0.0.1/18180; printf "GET /realms/yata HTTP/1.0\r\nHost: localhost\r\n\r\n" >&3; head -1 <&3 | grep -q 200' 2>/dev/null && break; sleep 2
done
podman run -d --name "$APP" --network host -e YATA_HTTP_PORT=18081 -e YATA_MODE=local \
  -e YATA_DB_URL=jdbc:postgresql://localhost:15433/yata -e YATA_DB_USER=yata -e YATA_DB_PASSWORD=$PASS \
  -e YATA_OIDC_ISSUER=http://localhost:18180/realms/yata -e YATA_OIDC_CLIENT_SECRET=$PASS \
  -e QUARKUS_HTTP_AUTH_PERMISSION_OPEN_PATHS=/.well-known/yata-scan-allowed \
  -e QUARKUS_HTTP_AUTH_PERMISSION_OPEN_POLICY=permit \
  -v "$WORK/src/app/target/quarkus-app:/deployments:ro" --entrypoint java \
  registry.access.redhat.com/ubi9/openjdk-21-runtime:latest -jar /deployments/quarkus-run.jar serve >/dev/null
for _ in $(seq 60); do podman exec "$KC" true; podman exec "$DB" true
  podman logs "$APP" 2>&1 | grep -q '画面を起動しました' && break; sleep 1; done

cat > "$WORK/web.json" <<JSON
{"baseUrl": "http://localhost:18081", "ownershipToken": "yata-owner-self", "startPath": "/", "maxMinutes": 4,
 "login": {"pageUrl": "http://localhost:18081/", "usernameEnv": "SELF_USER", "passwordEnv": "SELF_PASSWORD",
           "loggedInText": "ログアウト", "checkPath": "/"},
 "screens": [],
 "excludes": [{"pattern": "/logout", "reason": "ログアウトする", "approvedBy": "local-test"}]}
JSON
export YATA_MODE=local YATA_ZAP_NETWORK=host SELF_USER=yata-admin1 SELF_PASSWORD=$PASS
export YATA_DB_URL=jdbc:postgresql://localhost:15433/yata YATA_DB_USER=yata YATA_DB_PASSWORD=$PASS
yata() { java -jar "$ROOT/app/target/quarkus-app/quarkus-run.jar" "$@"; }
yata scan-web --target yata --config "$WORK/web.json" --out "$WORK/result.json"
code=0
yata evaluate --target yata-self --kind web --result "$WORK/result.json" --report "$WORK" || code=$?
python3 -I -c 'import json, sys
r = json.load(open(sys.argv[1])); c = r["coverage"]
print(c and "画面 %d/%d %s" % (c["examined"], c["total"], c["missed"]))
for f in r["findings"]: print(f["severity"], f["checkId"], f["location"], f["evidence"])' "$WORK/result.json"
rm -rf "$WORK/src"
exit $code
