# Running scans and reports

[日本語](testing.md) | **English**

Verdicts, web screen scans, API and MCP tests, and reports.

[Back to README](../README.en.md)

## Verdicts and reports

`app/` also runs as a command. Finding history is kept in PostgreSQL.

```bash
java -jar app/target/quarkus-app/quarkus-run.jar <command> ...
```

| Command | Meaning |
|---|---|
| `scan-web --target name --config settings.json --out result.json` | Safe-mode ZAP scan of web screens, with the share of screens checked |
| `scan-image --target name (--image image \| --input tar) --out result.json` | Trivy check for vulnerabilities, end-of-life OS and secrets |
| `verify-signature --target name --image name@sha256:… --key cosign.pub --out result.json` | Verify the signature with cosign |
| `import-rhacs --target name --scan roxctl.json [--digest …] [--feed-date …] --out result.json` | Import `roxctl image scan --output json` (vulnerabilities only) |
| `evaluate --target name --kind image,kafka --result result.json … --report folder` | Produce the verdict, `report.html` and `report.json` |

`evaluate` exits with 0 for pass, 1 for fail and 2 when it cannot decide.
Results in local mode are "Reference (no problem)", "Reference (problems)" or "Reference (undetermined)". The last means nothing failed but something, such as outdated rules, could not be confirmed.
The report is HTML printable on A4. Make a PDF with the browser's print function.

Environment variables: `YATA_MODE` (`local` by default; results are "for reference"), `YATA_DB_URL`, `YATA_DB_USER`, `YATA_DB_PASSWORD`,
`YATA_TRIVY_OFFLINE` (`true` to not update the vulnerability database),
`YATA_COSIGN_TLOG` (`false` to skip the public Rekor log; `local` mode only).

The signature check and the component scan must target the same sha256 image. If the component scan uses a tar (`--input`),
the sha256 is unknown and the signature check fails.

For a local end-to-end check, run the Kafka check first and then:

```bash
deploy/local/e2e-stage2.sh
```

It uses Trivy, cosign and Podman. Signature checks use a test registry listening only locally
(`deploy/local/registry.py`) and throwaway keys; no signature information is sent outside.

## Scanning web screens

**Use only against targets you are permitted to test.** Place the same value as `ownershipToken` at `/.well-known/yata-scan-allowed` on the target.
Without a match nothing is scanned. Unless active scanning is turned on, no attack requests are sent and only links are followed. Apps that change data just by opening a link are still affected.
List those paths in `excludes`.

```json
{"baseUrl": "https://app.example", "ownershipToken": "…", "startPath": "/", "maxMinutes": 5,
 "login": {"pageUrl": "https://app.example/login", "usernameEnv": "WEB_USER", "passwordEnv": "WEB_PASSWORD",
           "loggedInText": "Log out", "checkPath": "/", "sessionCookie": "SID"},
 "screens": ["/orders", "/settings"],
 "excludes": [{"pattern": "/logout", "reason": "logs out", "approvedBy": "owner"}]}
```

- Use a low-privilege user dedicated to scanning. Pass the password in an environment variable, not in the file.
- `screens` lists the screens to register. A screen with no link is not counted unless listed here.
- Environment variables: `YATA_CONTAINER_RUNNER` (default `podman`), `YATA_ZAP_IMAGE`, `YATA_ZAP_NETWORK`.
- Screens switched by `#` (such as `#domains`) are opened one by one in a browser. If one shows the same as a non-existent `#`
  or as the page without `#`, it counts as not checked. Differences in numbers are ignored.
  At most 60 screens are opened. Only sign-in forms that take user name and password together are supported.
- Responses of another site's sign-in page (such as Keycloak) are not reported against the target.
  Forms without a password field (such as user name first) cannot be excluded.
- For targets with a sign-in, personal-looking values are reported only if the same URL can be read without signing in.
  A redirect to the sign-in page, 401, 403 and 404 are not reported. If this cannot be checked, or there is no sign-in, they are reported.
- The verdict is made with `evaluate --kind web`. Coverage below 90% fails.

End-to-end check:

```bash
deploy/local/e2e-stage3.sh
```

## API test

"API test" under "More checks" calls the target's APIs in a test environment as each role, using reads (GET) only. It checks that anonymous or ordinary users cannot call APIs they must not, and looks for weaknesses in responses (cross-origin reads allowed, values that look like personal data, errors exposing internals, cacheable responses, type sniffing). Only whether the call succeeded and the kind of weakness are recorded, not bodies or values. Scanning a target with saved APIs also runs this test and includes it in findings, verdict and report (forbidden APIs and cross-origin reads are high; personal-looking values and errors medium; the rest low). If it cannot run, the result is "cannot decide". Results of "Try" in the tab are not included in reports. No update or delete APIs are called and no attack strings are sent.

## MCP server test

With MCP test settings in the registration, a scan connects to the MCP server (Streamable HTTP) as each role. Only test-environment targets can register them; place the ownership value at `/.well-known/yata-scan-allowed`.

```json
{"baseUrl":"http://localhost:18506","path":"/mcp",
 "roles":[{"name":"user","tokenEnv":"YATA_SECRET_DUMMY_MCP_USER"},{"name":"admin","tokenEnv":"YATA_SECRET_DUMMY_MCP_ADMIN"}],
 "tools":[{"name":"search_orders","allow":["user","admin"]},{"name":"delete_order","allow":["admin"]}]}
```

It checks connection without authentication, the tools each role can see, suspicious instructions, invisible characters and personal-looking values in descriptions, and Origin checking. Tools are never executed. Start and register practice servers with `deploy/dummy.sh up data`.

## Per-user data, column and row permissions, personal data candidates, HAR

- Add `"bola":{"path":"/api/orders/{id}","ids":{"roleA":"1001","roleB":"2002"}}` to the API test settings to check that one user cannot read the other's ID (GET only).
- Postgres table settings accept `"columns":{"email":["admin"]}` (roles allowed to read) and `"rowLimited":["user"]` (roles that should be row-restricted). Checked only when given. Row restriction is checked from the settings; no rows are read.
- "Load tables from the target" in the permission table suggests personal data candidates from column names. A person sets the mark.
- Choosing a HAR file when registering a target fills the screen and exclusion fields. The file is not uploaded.

## Notification of permission changes, pinned MCP tools, SARIF

- For targets with an access matrix, you are notified of the count when reach grows since the previous run.
- Approving definitions on the MCP result screen makes later scans report changed and added tools (administrators only). Only hashes are kept, not descriptions.
- SARIF 2.1.0 can be exported from the result screen.

## Fix reports

When someone tells you a finding is fixed, record it with "Fix reported" on the finding screen: who reported it, the date and what was done (operators of the site and administrators).
A report alone does not count as fixed. The next scan sorts it into "Fix confirmed", "Still present" or "Cannot verify". "Still present" raises a notification.
The result list and the printable report show the status as of the time you view them. Saved scan results and verdicts are not changed.

## Importing external scan results (OpenSCAP, RHACS)

Choose a file under "Files and results added to scans" on the target (administrators). It enters the verdict and report from the next scan.

| Import | Example |
|---|---|
| OpenSCAP results or ARF | `oscap xccdf eval --profile <profile> --results results.xml <SSG ds file>` |
| RHACS | `roxctl image scan --image <image> --output json` |

- Failed OpenSCAP rules become findings (high is High, medium is Medium, others Low). Check output is not read.
- Results with error or unknown rules, or older than 7 days, are "undetermined".
- Decompress Compliance Operator ARF files before importing.
- "Remove" also removes the findings; past reports remain. Files up to 30MB.

## SARIF from other tools, pass conditions, evidence

- **SARIF**: import it under "Files and results added to scans" on the target. It is shown for reference only unless you choose "Count in the verdict". Messages and code snippets are not read. Severity comes from `security-severity` (7+ High, 4+ Medium), otherwise `level` (error High, warning Medium).
- **Pass conditions**: under "Rules", administrators can change the minimum screen coverage (50 to 100%). Verdicts made with a value other than 90% carry it in the rule version. The zero-High condition cannot be changed.
- **Evidence**: "Audit evidence" on the target exports a JSON with permission table versions and approvers, pairs tried in the latest scan, verdict, exclusions and fix reports.

## Check under load

Checks that calls which must be refused stay refused when the system is busy (no fail-open). Administrators and operators start it from "Check under load" on a target (verification web targets; save roles and APIs in "API test" first).

1. Start the load on the target with Gangi or similar. **Yata generates no load.**
2. Choose 1 to 10 minutes. In addition to the normal scan, the saved APIs are read about every 2 seconds.

| Check | Finding when |
|---|---|
| API-LOAD-FAILOPEN (High) | A role that must not, or an anonymous user, could call an API |
| API-LOAD-ERROR (Medium) | An error response exposed internal details |
| API-LOAD-AVAIL (Medium) | An allowed role failed or was limited |

Yata cannot tell whether load was really applied. The result shows median response times; compare them with your load tool. A later normal scan may be "undetermined" because the finding was not rechecked; run this check again.
Race conditions (double processing), long soak tests and stopping dependencies are not covered.
