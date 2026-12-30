#!/usr/bin/env bash
# Yata の Postgres の試験を試すダミーを起動・停止する。値はダミーだけで使う。
#   deploy/dummy-db.sh up 所有確認の値(弱点あり) 所有確認の値(直した形)
#   deploy/dummy-db.sh down
# 弱点あり: localhost:18508 / 直した形: localhost:18509
set -euo pipefail
IMAGE=docker.io/library/postgres:16-alpine
PASS=yata-local-only
down() { podman rm -f yata-dummy-db-bad yata-dummy-db-fixed >/dev/null 2>&1 || true; }
case "${1:-}" in
  down) down ;;
  up)
    [[ $# == 3 ]] || { echo "使い方: $0 up 値 値" >&2; exit 1; }
    down
    # 弱点あり: パスワードなし、暗号化なし
    podman run -d --name yata-dummy-db-bad -p 127.0.0.1:18508:5432 -e POSTGRES_PASSWORD=$PASS -e POSTGRES_DB=shop \
      -e POSTGRES_HOST_AUTH_METHOD=trust $IMAGE >/dev/null
    podman run -d --name yata-dummy-db-fixed -p 127.0.0.1:18509:5432 -e POSTGRES_PASSWORD=$PASS -e POSTGRES_DB=shop \
      $IMAGE >/dev/null
    for n in bad fixed; do
      for _ in $(seq 60); do podman exec yata-dummy-db-$n pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && break; sleep 1; done
    done
    sql() { podman exec -i yata-dummy-db-$1 psql -q -v ON_ERROR_STOP=1 -U postgres -d shop; }
    for n in bad fixed; do
      token=$2; [[ $n == fixed ]] && token=$3
      [[ $token =~ ^yata-owner-[0-9a-f]+$ ]] || { echo "所有確認の値が不正です" >&2; exit 1; }
      sql $n <<SQL
COMMENT ON DATABASE shop IS '$token';
CREATE TABLE public.orders (id int);
CREATE TABLE public.customers (id int, email text);
CREATE ROLE shop_app LOGIN PASSWORD '$PASS';
CREATE ROLE shop_admin LOGIN PASSWORD '$PASS';
GRANT SELECT ON public.orders TO shop_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.orders, public.customers TO shop_admin;
SQL
    done
    sql bad <<SQL
GRANT SELECT, UPDATE ON public.customers TO shop_app;
ALTER ROLE shop_app CREATEDB;
SQL
    # 直した形: 自己署名の証明書で TLS にして、暗号化していない接続を断る
    # 証明書は手元の openssl で作る (コンテナに何も取得しない)
    tmp=$(mktemp -d)
    openssl req -new -x509 -days 30 -nodes -subj /CN=localhost -keyout "$tmp/server.key" -out "$tmp/server.crt" 2>/dev/null
    printf 'local all all trust\nhostssl all all all scram-sha-256\n' > "$tmp/pg_hba.conf"
    for f in server.key server.crt pg_hba.conf; do podman cp "$tmp/$f" yata-dummy-db-fixed:/var/lib/postgresql/data/$f; done
    rm -rf "$tmp"
    podman exec yata-dummy-db-fixed sh -c 'cd /var/lib/postgresql/data && chown postgres server.key server.crt pg_hba.conf && chmod 600 server.key'
    echo "ALTER SYSTEM SET ssl = on; SELECT pg_reload_conf();" | sql fixed >/dev/null
    ;;
  *) echo "使い方: $0 up 値 値 | down" >&2; exit 1 ;;
esac
