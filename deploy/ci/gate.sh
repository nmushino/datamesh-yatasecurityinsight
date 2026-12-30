#!/usr/bin/env bash
# CI の合否。対象の診断を依頼し、終わるまで待って、結果が合格でなければ失敗にする。
#   使い方: YATA_URL=http://localhost:8400 gate.sh 対象の名前
#   ALLOW_REFERENCE=1 なら、「参考 (問題なし)」も通す (手元の確認用)
# 注意: Yata はブラウザのログインだけに対応している。ログインを有効にした環境では、まだ使えない。
set -euo pipefail
: "${YATA_URL:?YATA_URL を指定する}"
target="${1:?対象の名前を指定する}"
[[ $target =~ ^[a-z0-9-]+$ ]] || { echo "対象の名前が不正です" >&2; exit 2; }
api() { curl -fsS --max-time 30 -H "X-Yata: 1" "$@"; }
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
