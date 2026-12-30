#!/usr/bin/env python3
"""手元で Yata の画面を試すための Keycloak の定義を作る。パスワードは手元専用の試験用。"""
import json
import sys

PASSWORD = "yata-local-only"


def user(name, group):
    return {"username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True,
            "firstName": name, "lastName": "Yata", "groups": [group],
            "credentials": [{"type": "password", "value": PASSWORD}]}


port = sys.argv[1] if len(sys.argv) > 1 else "8400"
groups = ["yata-admin", "yata-operator", "yata-viewer"]
print(json.dumps({
    "realm": "yata", "enabled": True, "sslRequired": "none", "accessTokenLifespan": 300,
    "groups": [{"name": g} for g in groups],
    "clients": [{"clientId": "yata", "enabled": True, "secret": PASSWORD, "publicClient": False,
                 "standardFlowEnabled": True,
                 "redirectUris": [f"http://localhost:{port}/*"],
                 "attributes": {"post.logout.redirect.uris": f"http://localhost:{port}/*"},
                 "protocolMappers": [{"name": "groups", "protocol": "openid-connect",
                                      "protocolMapper": "oidc-group-membership-mapper",
                                      "config": {"claim.name": "groups", "full.path": "false",
                                                 "access.token.claim": "true", "id.token.claim": "true"}}]}],
    "users": [user("yata-admin1", "yata-admin"), user("yata-op1", "yata-operator"),
              user("yata-view1", "yata-viewer")]}, indent=1))
