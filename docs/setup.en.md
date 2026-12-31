# Setup and operation

[日本語](setup.md) | **English**

Building, starting, sign-in, environment variables, dummies and tests.

[Back to README](../README.en.md)

## Build and unit tests

```bash
mvn package
```

## The application and scheduled runs

It does not start without Keycloak sign-in. Put users in the groups `yata-admin`, `yata-operator` or `yata-viewer`.

```bash
YATA_OIDC_ISSUER=https://keycloak.example/realms/yata YATA_OIDC_CLIENT_SECRET=... \
YATA_DB_URL=jdbc:postgresql://localhost:5432/yata YATA_DB_USER=yata YATA_DB_PASSWORD=... \
java -jar app/target/quarkus-app/quarkus-run.jar serve
```

| Environment variable | Meaning |
|---|---|
| `YATA_HTTP_HOST`, `YATA_HTTP_PORT` | Listen address (default `127.0.0.1:8400`) |
| `YATA_BEHIND_PROXY` | `true` if TLS is terminated in front |
| `YATA_SECRET_…` | Values used to sign in to targets. Registrations may only name these variables |
| `YATA_FILES_DIR` | Folder for Kafka test settings and signature public keys (placed by an administrator) |
| `YATA_WEBHOOK_URL`, `YATA_PUBLIC_URL` | External notification destination and the base of links in notifications |

- Assigned sites are set in the administration screens. Non-administrators can only work with targets of their sites.
- Target registrations and finding exclusions take effect after an administrator approves them. Approving your own request is recorded as self-approval.
- Runs are executed one at a time. Scheduled runs are started by this process; a run that cannot start within an hour is skipped. Choose "Everything", "Component check only" (targets with an image) or "Crawl only" (targets with screens; it reports added and removed screens and does not change the verdict). On a target's edit screen you can require approval, so that setting changes are not used until approved. Secret names (`YATA_SECRET_…`) used in target settings must first be assigned to the site under Admin, Sites; unassigned names cannot be registered or approved. A site written as "tokyo/payments" divides a site into projects. Records past retention can be deleted by hand under Admin status once turned on there; review the counts first, as it cannot be undone. A component-only run reuses the other results from the previous run; once those are 7 or more days old, the verdict is undetermined.
- Emergency stop cancels waiting runs and stops the scan containers Yata started.
- Require multi-factor authentication for administrators in Keycloak. Yata does not check this.

For local use, run the following. The database and Keycloak run in Podman containers; Yata itself runs on the Mac.
Open <http://localhost:8400>. Stop with `deploy/podman.sh down`; data is kept. Running `up` again restarts it.
Values you set every time can go in `deploy/local.env` (see `deploy/local.env.example`).

```bash
deploy/podman.sh up
```

### Dummies to try scans

See [Dummy apps in the README](../README.en.md#dummy-apps) for how to start them and the list of targets.

### Impact simulation

"Impact simulation" under the gear's "Configuration" compares the cost of fixing and not fixing vulnerabilities.
Many defaults are placeholders. Replace them with your own figures and press "Save".

### Turning sign-in off (local development)

Switch it under the gear's "Configuration" → "Sign-in". While off, anyone and any program able to access this Mac is an administrator.
It only works in local mode listening on 127.0.0.1. The switch is recorded in the operation log.

### Printable report

Cover, summary, finding details (one entry per kind, with how to fix and classification), then what was and was not checked.
The new layout applies to scans made with this version or later.

### AI assessment

"Assess with AI" on reports and findings uses a model on this Mac. Only the kind and location of a finding are passed, never values.
It connects to an OpenAI-compatible API (`YATA_AI_URL`, default Ollama's `http://127.0.0.1:11434/v1`); the model is `YATA_AI_MODEL`.
Destinations outside this Mac cannot be set. Answers are advisory and do not affect the verdict.

To prepare and start Ollama (`brew install ollama` and `ollama pull gemma4:12b-it-q4_K_M` are needed only once):

```bash
OLLAMA_CONTEXT_LENGTH=8192 ollama serve
```

To try the screens locally, run the following. It starts Keycloak, the database and a practice app, checks them, and leaves them running.
Open <http://localhost:18388>; users are `yata-admin1`, `yata-op1`, `yata-view1` (passwords are in `deploy/local/ui-realm.py`).

```bash
KEEP=1 deploy/local/e2e-stage4.sh
```

To run image and Kafka targets through the application, run `deploy/local/e2e-stage4-engines.sh` after `e2e-stage2.sh`.

To scan Yata's own screens with Yata, run `deploy/local/self-check.sh`.

## Updating ZAP rules

Add-ons (`.zap`) placed in `deploy/local/work/zap-addons/` are mounted read-only into the scan container. Yata never downloads them on its own.

Pressing "Get the latest rules" under the gear's "Configuration" → "ZAP scan rules" (administrators only) downloads the outdated ones of
`pscanrules` and `retire` from the official releases (`github.com/zaproxy/zap-extensions`) and places them only if size and hash match the list.
It is recorded in the operation log. The hashes come from the same list as the download addresses, so tampering with the list itself cannot be detected.
Without internet access, place them by hand.

Get them from the official list `ZapVersions-2.17.xml` in `zaproxy/zap-admin` and verify the hash first.

When started with `deploy/podman.sh`, each scan reads this list and checks that `pscanrules` and `retire` are current.
The rule date used for the verdict is "when they were last confirmed current". If a newer version exists the date does not advance, and after 14 days the rules count as old.
Set `YATA_ZAP_VERSIONS_URL` empty to skip the check (the image's creation date is used).

Each scan also compares the digest of `zaproxy/zap-stable:latest` on Docker Hub with the local one.
If they differ, or newer rules exist, a single notification (bell) is raised. Nothing is downloaded.
If you change `YATA_ZAP_IMAGE`, change `YATA_ZAP_RELEASE_URL` to match, or empty it.

## Tests

Java tests run with Maven; screen logic and English translation tests run with Node.js 18 or later. No extra libraries.

```bash
mvn -o package
```

```bash
node --test app/src/test/js/
```
