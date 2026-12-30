#!/usr/bin/env python3
"""手元の Keycloak から試験用のトークンを取る。止めた利用者の用意もする。値は使い捨ての環境のもの。"""
import json, sys, time, urllib.parse, urllib.request, base64

BASE = "http://localhost:18180"


def post(path, form):
    data = urllib.parse.urlencode(form).encode()
    with urllib.request.urlopen(BASE + path, data, timeout=10) as r:
        return json.load(r)


def token(client, secret):
    return post("/realms/yata/protocol/openid-connect/token",
                {"grant_type": "client_credentials", "client_id": client, "client_secret": secret})["access_token"]


def admin(method, path, bearer, body=None):
    req = urllib.request.Request(BASE + "/admin/realms/yata" + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + bearer, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        text = r.read()
        return json.loads(text) if text else None


def claims(t):
    part = t.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def main():
    secret = sys.argv[1]
    valid = token("app-allowed", secret)
    head, payload, signature = valid.split(".")
    # 署名の1文字を変える (末尾の文字は余りのビットがあるので、先頭を変える)
    tampered = ".".join([head, payload, ("A" if signature[0] != "A" else "B") + signature[1:]])
    expired = token("app-expired", secret)
    stopped = token("app-revoked", secret)  # 止める前に発行されたトークン
    bearer = post("/realms/master/protocol/openid-connect/token",
                  {"grant_type": "password", "client_id": "admin-cli", "username": "admin",
                   "password": secret})["access_token"]
    client = admin("GET", "/clients?clientId=app-revoked", bearer)[0]
    client["enabled"] = False
    admin("PUT", "/clients/" + client["id"], bearer, client)
    # ブローカーは時計のずれを30秒まで許すので、それより後まで待つ
    time.sleep(max(0, claims(expired)["exp"] + 35 - time.time()))
    print("export YATA_TOKEN_TAMPERED=" + tampered)
    print("export YATA_TOKEN_EXPIRED=" + expired)
    print("export YATA_TOKEN_STOPPED=" + stopped)


if __name__ == "__main__":
    main()
