#!/usr/bin/env bash
# 手元の Kafka (Podman) で試験プログラムを通して確かめる。
# 設定ミスのない構成は合格し、ミスを1つ入れた構成は不合格になることを見る。
# 使い方: deploy/local/e2e.sh [clean|no-auth|read-all|dlq|old-token ...]
# old-token は OAUTH=1 の場合だけ。利用者を止めても、発行済みのトークンが使えることを見つける。
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/deploy/local/work"
KAFKA=yata-e2e-kafka
REGISTRY=yata-e2e-registry
PASS=yata-local-only   # 手元の使い捨ての証明書と利用者のためだけの値

# 既定の kafka-native は SCRAM の認証を処理できないので、mTLS だけを試す。
# JVM 版のイメージを指定すると SCRAM も試す: KAFKA_IMAGE=docker.io/apache/kafka:4.2.0 SCRAM=1
IMAGE=${KAFKA_IMAGE:-docker.io/apache/kafka-native:4.2.0}
export SCRAM=${SCRAM:-0}
export OAUTH=${OAUTH:-0}
KEYCLOAK=yata-e2e-keycloak

cleanup() { [[ -n ${KEEP:-} ]] || podman rm -f "$KAFKA" "$REGISTRY" "$KEYCLOAK" >/dev/null 2>&1 || true; }
trap cleanup EXIT

certs() {
  # 発行の日を1日前にするのも、コンテナの時計の遅れのため
  rm -rf "$WORK/certs"; mkdir -p "$WORK/certs"; cd "$WORK/certs"
  kt() { keytool "$@" -storetype PKCS12 -storepass "$PASS" 2>/dev/null; }
  for ca in ca otherca; do
    kt -genkeypair -keystore $ca.p12 -alias ca -keyalg RSA -keysize 2048 -validity 30 -dname "CN=yata-$ca" -ext bc:c=ca:true -startdate -1d
    kt -exportcert -keystore $ca.p12 -alias ca -rfc -file $ca.crt
  done
  kt -importcert -noprompt -keystore truststore.p12 -alias ca -file ca.crt
  issue() { # 名前 CN CA 追加の引数...
    local name=$1 cn=$2 ca=$3; shift 3
    kt -genkeypair -keystore $name.p12 -alias key -keyalg RSA -keysize 2048 -validity 30 -startdate -1d -dname "CN=$cn"
    kt -certreq -keystore $name.p12 -alias key -file $name.csr
    kt -gencert -keystore $ca.p12 -alias ca -infile $name.csr -outfile $name.crt -rfc -startdate -1d "$@"
    kt -importcert -noprompt -keystore $name.p12 -alias ca -file $ca.crt
    kt -importcert -noprompt -keystore $name.p12 -alias key -file $name.crt
  }
  issue broker broker ca -validity 30 -ext san=dns:localhost,ip:127.0.0.1
  issue admin admin ca -validity 30
  issue allowed app-allowed ca -validity 30
  issue denied app-denied ca -validity 30
  issue revoked app-revoked ca -validity 30
  issue general general ca -validity 30
  issue otherapp other-app ca -validity 30
  issue expired app-allowed ca -startdate -3d -validity 1
  issue invalid app-allowed otherca -validity 30
  chmod 644 ./*.p12
  cd "$ROOT"
}

broker() { # 構成
  local extra_listener="" extra_map="" extra_adv="" ports=(-p 19095:19095 -p 19096:19096)
  if [[ $1 == no-auth ]]; then
    extra_listener=",OPEN://:19092"; extra_map=",OPEN:PLAINTEXT"; extra_adv=",OPEN://localhost:19092"; ports+=(-p 19092:19092)
  fi
  local scram_listener="" scram_map="" scram_adv=""
  if [[ $SCRAM == 1 ]]; then
    scram_listener=",SCRAM://:19096"; scram_map=",SCRAM:SASL_SSL"; scram_adv=",SCRAM://localhost:19096"
  fi
  local oauth_listener="" oauth_map="" oauth_adv="" oauth_props="" opts=()
  local realm=http://localhost:18180/realms/yata
  local jwks=http://host.containers.internal:18180/realms/yata/protocol/openid-connect/certs
  if [[ $OAUTH == 1 ]]; then
    oauth_listener=",OAUTH://:19097"; oauth_map=",OAUTH:SASL_SSL"; oauth_adv=",OAUTH://localhost:19097"
    ports+=(-p 19097:19097)
    opts=(-e "KAFKA_OPTS=-Dorg.apache.kafka.sasl.oauthbearer.allowed.urls=$jwks")
    local n=listener.name.oauth
    oauth_props="$n.sasl.enabled.mechanisms=OAUTHBEARER
$n.oauthbearer.sasl.jaas.config=org.apache.kafka.common.security.oauthbearer.OAuthBearerLoginModule required;
$n.oauthbearer.sasl.server.callback.handler.class=org.apache.kafka.common.security.oauthbearer.OAuthBearerValidatorCallbackHandler
$n.oauthbearer.sasl.oauthbearer.jwks.endpoint.url=$jwks
$n.oauthbearer.sasl.oauthbearer.expected.issuer=$realm
$n.oauthbearer.sasl.oauthbearer.expected.audience=account
$n.oauthbearer.sasl.oauthbearer.sub.claim.name=preferred_username"
  fi
  # weak-config と default-allow は、ブローカーの設定にミスを入れる
  local autocreate=false weak_props=""
  if [[ $1 == weak-config ]]; then autocreate=true; weak_props="ssl.endpoint.identification.algorithm="; fi
  if [[ $1 == default-allow ]]; then weak_props="allow.everyone.if.no.acl.found=true"; fi
  cat > "$WORK/server.properties" <<PROPS
node.id=1
process.roles=broker,controller
controller.quorum.voters=1@localhost:9093
controller.listener.names=CONTROLLER
listeners=MTLS://:19095,CONTROLLER://:9093$scram_listener$oauth_listener$extra_listener
advertised.listeners=MTLS://localhost:19095$scram_adv$oauth_adv$extra_adv
listener.security.protocol.map=MTLS:SSL,CONTROLLER:SSL$scram_map$oauth_map$extra_map
inter.broker.listener.name=MTLS
ssl.keystore.location=/certs/broker.p12
ssl.keystore.password=$PASS
ssl.truststore.location=/certs/truststore.p12
ssl.truststore.password=$PASS
listener.name.mtls.ssl.client.auth=required
listener.name.controller.ssl.client.auth=required
sasl.enabled.mechanisms=SCRAM-SHA-512
listener.name.scram.sasl.enabled.mechanisms=SCRAM-SHA-512
listener.name.scram.scram-sha-512.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required;
authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer
super.users=User:CN=broker;User:CN=admin
auto.create.topics.enable=$autocreate
$weak_props
# コンテナの時計が手元より遅れていても、書き込めるようにする (Mac のスリープ後に起きる)
log.message.timestamp.after.max.ms=86400000
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
log.dirs=/tmp/kraft-logs
$oauth_props
PROPS
  podman run -d --name "$KAFKA" "${ports[@]}" ${opts[@]+"${opts[@]}"} -v "$WORK/certs:/certs:ro" \
    -v "$WORK/server.properties:/mnt/shared/config/server.properties:ro" "$IMAGE" >/dev/null
  for _ in $(seq 60); do
    if podman logs "$KAFKA" 2>&1 | grep -q 'Kafka Server started'; then return; fi
    sleep 1
  done
  podman logs "$KAFKA" 2>&1 | tail -30; exit 1
}

registry() {
  podman run -d --name "$REGISTRY" -p 18089:8080 quay.io/apicurio/apicurio-registry:3.3.1 >/dev/null
  local api=http://localhost:18089/apis/ccompat/v7
  for _ in $(seq 90); do curl -fs $api/subjects >/dev/null 2>&1 && break; sleep 1; done
  curl -fsS -X PUT $api/config -H 'Content-Type: application/vnd.schemaregistry.v1+json' -d '{"compatibility":"BACKWARD"}' >/dev/null
  curl -fsS -X POST $api/subjects/yata-orders-value/versions -H 'Content-Type: application/vnd.schemaregistry.v1+json' \
    -d '{"schema":"{\"type\":\"record\",\"name\":\"Order\",\"fields\":[{\"name\":\"id\",\"type\":\"string\"}]}"}' >/dev/null
  # 既定値のない項目の追加は、後方互換ではない
  echo '{"type":"record","name":"Order","fields":[{"name":"id","type":"string"},{"name":"added","type":"string"}]}' \
    > "$WORK/incompatible.avsc"
}

keycloak() {
  python3 -I - "$PASS" > "$WORK/realm.json" <<'PY'
import json, sys
secret = sys.argv[1]
def client(name, **attributes):
    return {"clientId": name, "enabled": True, "secret": secret, "publicClient": False,
            "serviceAccountsEnabled": True, "standardFlowEnabled": False, "attributes": attributes}
print(json.dumps({"realm": "yata", "enabled": True, "accessTokenLifespan": 600, "clients": [
    client("app-allowed"), client("app-denied"), client("app-revoked"),
    client("app-expired", **{"access.token.lifespan": "1"})]}))
PY
  chmod 644 "$WORK/realm.json"
  podman run -d --name "$KEYCLOAK" -p 18180:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
    -e KC_BOOTSTRAP_ADMIN_PASSWORD="$PASS" -v "$WORK/realm.json:/opt/keycloak/data/import/yata-realm.json:ro" \
    quay.io/keycloak/keycloak:26.8.2 start-dev --import-realm --hostname=http://localhost:18180 >/dev/null
  for _ in $(seq 120); do
    curl -fs http://localhost:18180/realms/yata >/dev/null 2>&1 && return; sleep 1
  done
  podman logs "$KEYCLOAK" 2>&1 | tail -30; exit 1
}

config() { # 構成
  python3 -I - "$WORK" "$1" <<'PY'
import json, os, sys
use_scram = os.environ["SCRAM"] == "1"
use_oauth = os.environ["OAUTH"] == "1"
work, variant = sys.argv[1], sys.argv[2]
pw = "${env:YATA_PASSWORD}"
def mtls(principal, store):
    return {"principal": principal, "bootstrap": "localhost:19095", "properties": {
        "security.protocol": "SSL", "ssl.keystore.location": "${dir}/certs/%s.p12" % store, "ssl.keystore.password": pw}}
def scram(user, password=pw):
    return {"principal": user, "bootstrap": "localhost:19096", "properties": {
        "security.protocol": "SASL_SSL", "sasl.mechanism": "SCRAM-SHA-512",
        "sasl.jaas.config": 'org.apache.kafka.common.security.scram.ScramLoginModule required username="%s" password="%s";' % (user, password)}}
listeners = ["localhost:19095"] + (["localhost:19096"] if use_scram else []) + (["localhost:19092"] if variant == "no-auth" else [])
methods = [{"name": "mtls", "type": "mtls", "allowed": mtls("app-allowed", "allowed"), "denied": mtls("app-denied", "denied"),
            "invalid": mtls("app-allowed", "invalid"), "expired": mtls("app-allowed", "expired"),
            "revoked": mtls("app-revoked", "revoked")}]
if use_scram:
    methods.append({"name": "scram", "type": "scram", "allowed": scram("app-allowed"), "denied": scram("app-denied"),
                    "invalid": scram("app-allowed", "wrong"), "revoked": scram("app-revoked")})
def oauth(client, token=None):
    who = {"token": token} if token else {
        "tokenUrl": "http://localhost:18180/realms/yata/protocol/openid-connect/token",
        "clientId": client, "clientSecret": pw}
    return {"principal": "service-account-" + client, "bootstrap": "localhost:19097",
            "properties": {"security.protocol": "SASL_SSL", "sasl.mechanism": "OAUTHBEARER"}, "oauth": who}
if use_oauth:
    listeners.append("localhost:19097")
    revoked = oauth("app-revoked", "${env:YATA_TOKEN_STOPPED}" if variant == "old-token" else None)
    methods.append({"name": "oauth", "type": "oauth", "allowed": oauth("app-allowed"), "denied": oauth("app-denied"),
                    "invalid": oauth("app-allowed", "${env:YATA_TOKEN_TAMPERED}"),
                    "expired": oauth("app-expired", "${env:YATA_TOKEN_EXPIRED}"), "revoked": revoked})
json.dump({
    "mode": "local",
    "truststore": {"ssl.truststore.location": "${dir}/certs/truststore.p12", "ssl.truststore.password": pw},
    "listeners": listeners,
    "admin": mtls("admin", "admin"),
    "topics": ["yata-orders", "yata-orders-dlq"],
    "methods": methods,
    "stances": [{"name": "一般の利用者", "client": mtls("general", "general")},
                {"name": "乗っ取られた別のアプリ", "client": mtls("other-app", "otherapp")}],
    "schema": {"registryUrl": "http://localhost:18089/apis/ccompat/v7", "subject": "yata-orders-value",
               "incompatibleSchemaFile": "${dir}/incompatible.avsc"}
}, open(work + "/probe.json", "w"), ensure_ascii=False, indent=2)
PY
}

# 期待した確認だけが不合格で、ERROR と NOT_RUN がないことを確かめる
judge() { # 構成 結果
  python3 -I - "$1" "$2" <<'PY'
import json, sys
expected = {"clean": [], "no-auth": ["KAFKA-AUTH-NONE", "KAFKA-TLS"],
            "read-all": ["KAFKA-AUTHZ-WIDE", "KAFKA-PII-REACH"], "dlq": ["KAFKA-PII-REACH"],
            "old-token": ["KAFKA-AUTH-REVOKED"],
            "admin-open": ["KAFKA-AUTHZ-ALTER", "KAFKA-AUTHZ-CREATE", "KAFKA-AUTHZ-GROUP"],
            "weak-config": ["KAFKA-AUTHZ-CLUSTER", "KAFKA-CFG-AUTO-CREATE", "KAFKA-CFG-HOSTNAME", "KAFKA-QUOTA"],
            "default-allow": ["KAFKA-AUTHZ-CLUSTER", "KAFKA-AUTHZ-CREATE", "KAFKA-AUTHZ-DEFAULT", "KAFKA-AUTHZ-GROUP"]}[sys.argv[1]]
checks = json.load(open(sys.argv[2]))["checks"]
failed = sorted(c["id"] for c in checks if c["status"] == "FAILED")
untested = [c["id"] for c in checks if c["status"] in ("ERROR", "NOT_RUN")]
# read-all は、すべてのトピックへの ACL があるので、ACL のないトピックの確認はできない
if sys.argv[1] == "read-all":
    untested.remove("KAFKA-AUTHZ-DEFAULT")
sys.exit(0 if failed == sorted(expected) and not untested else 1)
PY
}

cd "$ROOT"
[[ -n ${SKIP_BUILD:-} ]] || mvn -o -q -B package
mkdir -p "$WORK"
CP="kafka-probe/target/yata-kafka-probe-0.1.0-SNAPSHOT.jar:kafka-probe/target/dependency/*"
failed=0
default="clean no-auth read-all dlq admin-open weak-config"
[[ $OAUTH == 1 ]] && default="$default old-token"
for variant in "${@:-$default}"; do
  for v in $variant; do
    echo "=== $v"
    cleanup; certs
    if [[ $OAUTH == 1 ]]; then keycloak; fi
    broker "$v"; registry; config "$v"
    java -cp "kafka-probe/target/test-classes:$CP" io.quarkusdroneshop.yata.local.LocalSetup "$WORK/certs" "$v" "$PASS"
    if [[ $OAUTH == 1 ]]; then
      tokens=$(python3 -I deploy/local/keycloak.py "$PASS"); eval "$tokens"
    fi
    # 画面で作った設定などを試す場合は、ファイルを差し替える
    if [[ -n ${PROBE_CONFIG:-} ]]; then cp "$PROBE_CONFIG" "$WORK/probe.json"; fi
    code=0
    YATA_PASSWORD=$PASS java -cp "$CP" io.quarkusdroneshop.yata.probe.Main "$WORK/probe.json" "$WORK/result-$v.json" || code=$?
    if judge "$v" "$WORK/result-$v.json"; then
      echo "OK   $v (終了コード ${code})"
    else
      echo "NG   $v (終了コード ${code})"; failed=1
    fi
  done
done
exit $failed
