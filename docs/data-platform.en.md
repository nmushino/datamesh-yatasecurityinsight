# Data platform tests

[日本語](data-platform.md) | **English**

Kafka, Postgres and Iceberg tests, and permission settings.

[Back to README](../README.en.md)

## End-to-end check with a local Kafka

Uses Podman, `keytool` and `python3`. It runs a correct configuration and configurations with one mistake each. It is OK when only the expected checks fail and none is indeterminate.

```bash
deploy/local/e2e.sh
```

| Variant | Mistake | Failing checks |
|---|---|---|
| `clean` | none | (all pass) |
| `no-auth` | a listener without authentication is open | KAFKA-AUTH-NONE, KAFKA-TLS |
| `read-all` | a permission reads all topics | KAFKA-AUTHZ-WIDE, KAFKA-PII-REACH |
| `dlq` | personal data in the dead-letter topic is readable | KAFKA-PII-REACH |
| `old-token` (OAuth only) | user disabled but Kafka permissions left (issued token still works) | KAFKA-AUTH-REVOKED |

The default image (`kafka-native`) cannot handle SCRAM, so only mTLS is tried.
Specify the JVM image to also try SCRAM and OAuth (Keycloak); the image is downloaded the first time.

```bash
KAFKA_IMAGE=docker.io/apache/kafka:4.2.0 SCRAM=1 OAUTH=1 deploy/local/e2e.sh
```

## Running against a test environment

```bash
java -cp 'kafka-probe/target/yata-kafka-probe-0.1.0-SNAPSHOT.jar:kafka-probe/target/dependency/*' \
  io.quarkusdroneshop.yata.probe.Main probe.json result.json
```

Exit code 0 means all passed, 1 some failed, 2 some could not be decided.

### Before you run

- **Do not use it on production clusters.** The probe writes to test topics and deletes all their contents at the end.
- Create the marker topic `yata.scan-allowed` on the cluster. Without it nothing is done.
- Prepare empty topics only for testing (including derived ones such as the DLQ). If they are not empty, it stops.
- Prepare users: an administrator; per mechanism an allowed, a denied and a disabled user; and a role that must not see personal data.

### Settings file

Write no secrets; read them from environment variables with `${env:NAME}`. `${dir}` is the folder of the settings file.
Fields are described in [Config.java](../kafka-probe/src/main/java/io/quarkusdroneshop/yata/probe/Config.java).

### OAuth settings

Set `security.protocol` and `sasl.mechanism` (`OAUTHBEARER`) in the user's `properties` and add `oauth`.

- Normal users: `{"tokenUrl": "…", "clientId": "…", "clientSecret": "${env:…}"}`
- Tampered, expired, or tokens issued before disabling: `{"token": "${env:…}"}`. Sent to Kafka as is, without local verification.

Two things can be checked separately for a disabled user.

- With `clientId`: does the authorization server refuse to issue a new token?
- With `token`: can a token issued before disabling still be used on Kafka? Kafka does not ask the authorization server, so unless permissions are removed it works until it expires.

With `clientId`, a mistyped secret also shows as "refused". Confirm the user can connect before disabling it.

Running `deploy/local/e2e.sh` writes a real example to `deploy/local/work/probe.json`.

## Additional checks of Kafka settings

Checks that topics without ACLs are not visible, that application users cannot read cluster administration information, old TLS versions, certificate host name verification, automatic topic creation and quotas. All are reads only. Authentication of Connect, Bridge and MirrorMaker, NetworkPolicy, encryption at rest and audit logs are not checked.

## Postgres and Iceberg tests

With test settings in the registration, a scan connects as each role and checks authentication, encryption and table permissions. Only test-environment targets can register them. No data is read or written (Postgres connects read-only and checks permissions with `LIMIT 0`; Iceberg is read only).

- Ownership: place the value shown on the target's screen in `COMMENT ON DATABASE` for Postgres, or in the property `yata-scan-allowed` of the configured namespace for Iceberg.
- Practice: `deploy/dummy.sh up data` starts and registers weak and fixed Postgres and Iceberg. For Kafka use `deploy/dummy.sh up kafka`.

## Additional checks that defences work

- Kafka: during a scan, confirms that a user without permission is refused joining groups, creating topics and changing settings (creation and change are only validated; nothing changes).
- API and web: add the following to the API test settings. Certificate and HTTPS checks run without settings (local HTTP excluded). Acceptance of old TLS versions is not checked.

```json
"loginLimit":{"usernameEnv":"YATA_SECRET_DUMMY_LIMIT_USER","attempts":10},
"rateLimit":{"path":"/api/shop/search","requests":30},
"logout":{"role":"user","path":"/logout","check":"/api/shop/me"}
```

## Permission settings (Postgres)

From "Open the permission table" on a target, choose a base level for each role (administer, read and write, read only, none), adjust only the tables that differ, and confirm. Only administrators can confirm; each confirmation adds a version. Once a version is confirmed, scans use it instead of `tables` in the registration JSON.

- By default, tables with personal data are readable only by roles whose base is "administer".
- With "undecided" tables, or tables missing from the version, the table permission check does not pass.
- Current permissions are not copied into the defaults.

## Access matrix (Postgres)

Result screens and reports show, per table and role, whether it could actually read and write, next to the expectation. Reach beyond what is allowed is also a finding. Missing reach (should read but cannot) is only listed. Scans using a permission table version record the version number.

## Access matrix (Kafka, Iceberg), name patterns, drafts, connection check

- Kafka lists test topics per user and role; writes by roles are not tried. Iceberg is read only.
- The permission table accepts name patterns such as `public.sales_*`. Per-table settings and "undecided" take precedence; among overlapping patterns the one with more fixed characters wins. Matched tables are shown in the report.
- Templates, saving drafts (not used by scans) and "Check the connection" on a target (administrators only) are available.

## Kafka settings screen, ACL impact, data paths, check after revocation, drafts from text, CI

- "Create the Kafka settings file here" on target registration downloads an mTLS or SCRAM settings file. Add OAuth by hand.
- On a Kafka target, entering a proposed ACL change shows permissions gained and lost. The cluster is not changed.
- "Data paths" under "More checks" groups places holding the same data and shows differences per role.
- On Postgres and Iceberg targets, you can measure how long after disabling a user it can no longer read. It measures only while the screen is open.
- The permission table can draft from text (local model). A person confirms it.
- `deploy/ci/gate.sh` gates CI. **It does not work yet where sign-in is enabled.** The Tekton task has not been tried on a cluster.

## Entering and changing test settings

Postgres, Iceberg and MCP settings are entered in form fields on the target registration screen. Later, change them with "Edit" in the target list (administrators, verification targets only; not while a scan is running).
Add rows for roles, tables and tools, and tick the roles allowed. Column restrictions are written as `email=admin; phone=admin`. Changes are recorded in the operation log.

## Importing a definition of who may read (YAML)

Choose a definition kept in Git on the target's "Permissions" screen; it becomes a draft of the permission table (administrators, Postgres targets). Differences from the current expectation are shown, and scans do not change until you confirm.

```yaml
principals:        # name in the definition: role of the target
  sales: general
assets:
  - name: public.orders
    readers: [sales, admin]
    writers: [admin]
  - name: public.customers
    pii: true
    readers: [admin]
```

- Tables without `readers`, or with a name that matches no role, are undecided. `readers: []` means nobody may read.
- Omitting `writers` means nobody may write. Writers must also be listed in `readers`.
- Tables not in the definition keep their current setting. Files with unknown keys are refused.
- You choose the file on the screen. Yata does not read a Git repository by itself.

## Listing resources, and comparing Kafka ACLs

- **Iceberg**: "Load tables from the Iceberg catalog" on the target's edit screen adds table names (owned verification targets only). Permissions are not read. Added tables have no allowed roles; choose them before saving.
- **Kafka**: import a definition of who may read under "Compare Kafka ACLs" on the target. From the next scan, ACLs are compared with it as `KAFKA-AUTHZ-MATRIX`. Nothing is read or written.

```yaml
principals:          # name in the definition: Kafka principal
  shop: User:shop-app
assets:
  - name: orders
    readers: [shop]
    writers: [shop]
```

An ACL that the definition does not allow is High; a missing ACL for an allowed user is Low. While any topic has no definition, the check is not passed. Group ACLs, `super.users` and the no-ACL setting are not considered.
