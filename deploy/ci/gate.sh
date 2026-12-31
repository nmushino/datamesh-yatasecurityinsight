#!/usr/bin/env bash
# CI の合否。対象の診断を依頼し、終わるまで待って、結果が合格でなければ失敗にする。
#   使い方: YATA_URL=http://localhost:8400 gate.sh 対象の名前
#   ALLOW_REFERENCE=1 なら、「参考 (問題なし)」も通す (手元の確認用)
# ログインが有効な環境では、CI 用のクライアントでトークンを取る (Yata 側で YATA_OIDC_CI_CLIENTS に指定する)。
#   YATA_TOKEN_URL (例: https://keycloak/realms/yata/protocol/openid-connect/token)、
#   YATA_CLIENT_ID、YATA_CLIENT_SECRET。秘密の値は CI の秘密の仕組みで渡す
set -euo pipefail
: "${YATA_URL:?YATA_URL を指定する}"
target="${1:?対象の名前を指定する}"
[[ $target =~ ^[a-z0-9-]+$ ]] || { echo "対象の名前が不正です" >&2; exit 2; }
# 秘密の値とトークンは、引数に出さないように標準入力で curl に渡す
token() {
  printf 'data-urlencode = "client_secret=%s"\n' "$YATA_CLIENT_SECRET" |
    curl -fsS --max-time 30 -K - -d grant_type=client_credentials --data-urlencode "client_id=$YATA_CLIENT_ID" "$YATA_TOKEN_URL" |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}
api() {
  if [[ -n ${YATA_TOKEN_URL:-} ]]; then
    # トークンは短い時間で切れるので、呼ぶたびに取り直す
    local t
    t=$(token)
    printf 'header = "Authorization: Bearer %s"\n' "$t" |
      curl -fsS --max-time 30 -K - -H "X-Yata: 1" -H "X-Requested-With: JavaScript" "$@"
  else
    curl -fsS --max-time 30 -H "X-Yata: 1" -H "X-Requested-With: JavaScript" "$@"
  fi
}
job=$(api -X POST "$YATA_URL/api/targets/$target/jobs" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["id"])')
for _ in $(seq 1 360); do
  read -r status run < <(api "$YATA_URL/api/jobs" | python3 -I -c '
import json, sys
j = next(j for j in json.load(sys.stdin) if j["id"] == int(sys.argv[1]))
print(j["status"], j.get("run_id") or "-")' "$job")
  case $status in
    QUEUED|RUNNING) sleep 5 ;;
    DONE) break ;;
    *) echo "診断が終わりませんでした: $status" >&2; exit 2 ;;
  esac
done
[[ $status == DONE ]] || { echo "時間内に終わりませんでした" >&2; exit 2; }
outcome=$(api "$YATA_URL/api/runs/$run" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["outcome"])')
echo "$target: $outcome ($YATA_URL/#runs/$run)"
[[ $outcome == PASS || ( $outcome == REFERENCE_OK && ${ALLOW_REFERENCE:-} == 1 ) ]]
