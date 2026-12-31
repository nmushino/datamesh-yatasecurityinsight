# Yata Security Insight

<p align="center">
  <img src="docs/banner.png" alt="Yata Security Insight, a security assessment tool for data mesh platforms" width="100%">
</p>

<p align="right">

[日本語](README.md) | **English**

</p>

A security assessment tool built with Quarkus. It looks for weaknesses in web apps, APIs and data platforms (Kafka, Postgres, Iceberg), both before release and in operation.
Use it only against environments you manage or have permission to test.

## Why we built it

In a data mesh, protecting screens and APIs is not enough. You need to confirm that **at every place the data passes
through, people who must not read it really cannot.** We built Yata because of these problems.

- There is no tool that confirms a Kafka-centred data mesh platform is secure
- There is no way to confirm that data stays protected between integrations
- We found nothing that inspects web, API and data platforms together

See [Why we built it](docs/why.en.md) for details.

## Features

| Area | Features | Details |
|---|---|---|
| Web screens | Safe-mode scan (ZAP), coverage of screens checked, sign-in, screen list from HAR | [Scanning](docs/testing.en.md#scanning-web-screens) |
| API and MCP | APIs callable by each role, weaknesses in responses, other users' data (BOLA), sign-in attempt and rate limits, MCP tools and descriptions, pinned definitions | [Scanning](docs/testing.en.md#api-test) |
| Images | Vulnerabilities, end-of-life OS, secrets, signature verification, import of RHACS results (command) | [Verdict](docs/testing.en.md#verdicts-and-reports) |
| Kafka | Authentication, authorization, TLS, broker settings, reach of personal data, schema compatibility | [Data platforms](docs/data-platform.en.md) |
| Postgres and Iceberg | Authentication, encryption, table, column and row permissions | [Data platforms](docs/data-platform.en.md#postgres-and-iceberg-tests) |
| Permission management | Versioned permission table, name patterns, drafts from text, access matrix, data paths, ACL impact, check after revocation | [Data platforms](docs/data-platform.en.md#permission-settings-postgres) |
| Reports | Verdict, difference from the last run, printable report, per-component summary, impact simulation, JSON / SARIF | [Scanning](docs/testing.en.md) |
| Operations | Dashboard, scheduled runs, notifications, approval of exclusions, assigned sites, operation log, emergency stop, Japanese / English, CI gate | [Setup and operation](docs/setup.en.md) |

## Security audit of MCP servers

Yata connects to MCP servers (Streamable HTTP), which hand data and operations to AI agents, once per role.

| What is checked | Check ID |
|---|---|
| Whether it can be used without authentication | `MCP-AUTH` |
| Whether a role sees tools it should not, and whether definitions changed after approval | `MCP-TOOLS` |
| Suspicious instructions or invisible characters in tool descriptions (tool poisoning) | `MCP-DESCRIPTION` |
| Values that look like personal data in tool descriptions | `MCP-PII` |
| Whether the Origin is checked | `MCP-ORIGIN` |

No tool is ever called. See [Scanning](docs/testing.en.md).

## Requirements

| To use | You need |
|---|---|
| Running locally | macOS, Podman (`podman machine`), Java 21, Maven. The database and Keycloak run in Podman; the app runs on the Mac |
| Web screen scans | The ZAP container (`zaproxy/zap-stable`) |
| Image scans | Trivy, cosign (signature verification) |
| Kafka tests | A test cluster, test users and empty topics ([before you run](docs/data-platform.en.md#before-you-run)) |
| AI assessment and drafts (optional) | Ollama or similar on the same Mac |
| Tests of the screen logic | Node.js 18 or later |

### Red Hat products and tools

No Red Hat subscription is needed to run it locally. This is where they apply and what has been verified.

| Product or tool | Used for | Status |
|---|---|---|
| [Red Hat Universal Base Image (UBI) 9](https://catalog.redhat.com/software/base-images) | Web dummies (`ubi9/python-312`), the Tekton task | Verified for the dummies. No login needed to pull |
| [Red Hat Advanced Cluster Security (RHACS)](https://docs.redhat.com/en/documentation/red_hat_advanced_cluster_security_for_kubernetes) | **Integration**: import `roxctl image scan --output json` from the screen into the verdict and report | Optional. Verified with a sample, not with real RHACS output. No direct API connection |
| [OpenSCAP](https://www.open-scap.org/) / SCAP Security Guide | **Integration**: import OS configuration scan results (XCCDF results, ARF) from the screen | Optional. Verified with a sample, not with real `oscap` output |
| [OpenShift Pipelines](https://docs.redhat.com/en/documentation/red_hat_openshift_pipelines) (Tekton) | CI gate (`deploy/ci/tekton-task.yaml`) | Optional. Not tried on a cluster |
| [Streams for Apache Kafka](https://docs.redhat.com/en/documentation/red_hat_streams_for_apache_kafka) | Target of the Kafka tests | Verified with local Apache Kafka, not with the product |
| [OpenShift](https://docs.redhat.com/en/documentation/openshift_container_platform) | Platform running the targets | There is no procedure for deploying Yata yet |

### Relationship to RHTSSC and RHACS

[Red Hat Trusted Software Supply Chain (RHTSSC)](https://www.redhat.com/en/solutions/trusted-software-supply-chain) and RHACS protect how components and images are built, and the running containers. Yata does not replace them: it checks **the running application, APIs and data permissions**, and gathers results into one verdict and report.

| Product | Responsibility | Connection with Yata |
|---|---|---|
| Trusted Artifact Signer (Sigstore) | Signing artifacts and recording verification | Verifies image signatures with `cosign` and a given public key. The transparency log check can be turned on by configuration. Keyless signatures and pointing to your own log are not supported. Not tried with the product |
| Trusted Profile Analyzer | Component analysis with SBOM and VEX | **Through files**. SBOM (CycloneDX, SPDX) and VEX can be exported, and registered SBOM and VEX files are used in scans. No API connection |
| Advanced Cluster Security (RHACS) | Image vulnerabilities, deployment policies, runtime detection | Imports image scan results (`roxctl`). Policy violations and runtime detection are not imported |

## What is checked in a data mesh

```mermaid
flowchart LR
  Y[Yata] -->|screen scan| W[Web screens]
  Y -->|read as each role| A[API / MCP]
  Y -->|components and signature| C[Container images]
  Y -->|authentication, authorization, reach| K[Kafka]
  Y -->|permissions| P[(Postgres)]
  Y -->|permissions| I[(Iceberg)]
  W --> A
  A --> K
  A --> P
  K --> I
```

| Principle | Meaning |
|---|---|
| Keep expected and actual apart | A person decides who may read. Current permissions are never copied into the expected values |
| Read only by default | The only writes are to topics reserved for Kafka tests (emptied afterwards) |
| Record what was not checked | Undecided or indeterminate items never count as a pass |

## Getting started

On macOS, run `podman machine start` first.

```bash
deploy/podman.sh up
```

Open http://localhost:8400. Stop it with `deploy/podman.sh down` (data is kept).
For sign-in, environment variables and settings used on every start, see [Setup and operation](docs/setup.en.md).

### Dummy apps

After `deploy/podman.sh up`, the following command starts practice targets and registers them under the site `dummy`.
The argument selects what to prepare (`web` if omitted).

```bash
deploy/dummy.sh up
```

```bash
deploy/dummy.sh up data
```

```bash
deploy/dummy.sh up kafka
```

```bash
deploy/dummy.sh up image
```

`deploy/dummy.sh up all` prepares everything, and `deploy/dummy.sh scan` scans the registered dummies one by one (this takes a while).
`deploy/dummy.sh down` stops them all. Targets and results stay in Yata.

Dummy targets can also be registered from "Configuration" → "Reset and dummies" (start them with `deploy/dummy.sh`). "Reset everything" on the same screen (administrators in local mode only) deletes targets and results. The operation log is kept.

| Argument | Target | Port | Contents |
|---|---|---|---|
| `web` | `dummy-bad` / `dummy-fixed` | 18501 / 18502 | Screens with weaknesses / fixed |
| | `dummy-spa` | 18503 | Screens switched by `#`, with weaknesses |
| | `dummy-keycloak` | 18504 | Sign-in with Keycloak |
| | `dummy-public` | 18505 | No sign-in, with weaknesses |
| `data` | `dummy-pg-bad` / `dummy-pg-fixed` | 18508 / 18509 | Leaky table permissions, no encryption / fixed |
| | `dummy-iceberg-bad` / `dummy-iceberg-fixed` | 18510 / 18511 | Leaky catalog permissions / fixed (HTTP, so the TLS finding remains) |
| | `dummy-mcp-bad` / `dummy-mcp-fixed` | 18506 / 18507 | MCP server with weaknesses / fixed |
| `kafka` | `dummy-kafka` | 19095 | Test Kafka, with a permission that reads all topics |
| `image` | `dummy-image` | 15055 | An image in a test registry |

- Sign-in values for the web dummies are in the table below.
- Kafka runs one variant at a time. `deploy/dummy.sh up kafka clean` gives the fixed one. Others: `no-auth`, `dlq`, `admin-open`, `weak-config`, `default-allow`. Needs `keytool`.
- `data` uses `openssl`; `image` uses Trivy (at scan time). Container images are downloaded the first time.

#### Sign-in values for the dummies

Use these to sign in by hand or while recording with a browser. All of them are for the dummies only.

| Target | URL | User | Password | Note |
|---|---|---|---|---|
| `dummy-bad` | http://localhost:18501 | `yata-scan` | `yata-local-only` | |
| `dummy-fixed` | http://localhost:18502 | `yata-scan` | `yata-local-only` | |
| `dummy-spa` | http://localhost:18503 | `yata-scan` | `yata-local-only` | |
| `dummy-keycloak` | http://localhost:18504 | `yata-scan` | `yata-local-only` | Signs in on the Keycloak page (18580) |
| `dummy-public` | http://localhost:18505 | none | none | No sign-in |
| `dummy-totp` | http://localhost:18520 | `yata-scan` | `yata-local-only` | One-time password seed (Base32): `JBSWY3DPEHPK3PXP` |

- `dummy-bad` and `dummy-fixed` also have the administrator `yata-scan-admin` (same password), used to compare permissions.
- In the scan settings, specify the environment variable names (`YATA_SECRET_DUMMY_USER`, `YATA_SECRET_DUMMY_PASSWORD`, `YATA_SECRET_DUMMY_TOTP`), not the values.

## Order of use

The first screen is the Dashboard.

1. Register a target under "Targets" → "Register a target". Registrations by non-administrators need an administrator's approval.
2. On the target's screen, place the ownership value on the target and press "Check the connection".
3. For Postgres, open "Open the permission table", decide who may read, and confirm.
4. Press "Scan now". Watch progress under "Status" and results under "Reports".
5. Fix the findings and scan again. Runs can also be scheduled.

## Limitations

- By default screen scans only follow links and send no attack requests. For verification-environment targets an administrator can enable "Active scan", which sends SQL injection, XSS and similar requests with ZAP's standard rules. Data can be damaged, so use test data you can restore. Yata has no attack code of its own.
- For OpenMetadata, export the table list as JSON and load it on the permission sheet. Yata does not connect to it, and this has not been tried with a real OpenMetadata.
- `deploy/helm/yata` and `deploy/container/Containerfile` run only Yata itself (the chart can also create a test Postgres and a Route; prepare Keycloak and the Secret first). Without Trivy and a container runtime, image component scans and screen scans do not work. Not deployed to a cluster.
- Web screen scans only follow links. No active scanning that sends attack requests.
- Kafka tests must not be run against production clusters.
- Authentication of Connect, Bridge and MirrorMaker, NetworkPolicy, encryption at rest and audit logs are not checked.
- The settings screen creates Kafka configurations for mTLS and SCRAM. Add OAuth by hand.
- Target settings can be changed with "Edit" in the list (administrators; site and environment cannot be changed). Postgres, Iceberg, MCP and BOLA are for verification targets only (save the "API test" first for BOLA).
- To use `deploy/ci/gate.sh` where sign-in is enabled, create a Keycloak client for CI (service account with `yata-operator` and assigned sites), set its ID in Yata's `YATA_OIDC_CI_CLIENTS`, and pass `YATA_TOKEN_URL`, `YATA_CLIENT_ID` and `YATA_CLIENT_SECRET`. The Tekton task has not been tried on a cluster.
- Dependency files (pom.xml, package-lock.json, requirements.txt and so on) registered on a target page are checked in the next scan. Nothing is fetched from outside, so indirect dependencies of pom.xml are limited to what the local Maven cache holds; for requirements.txt only listed packages are checked.
- Testing from an API specification covers only GET operations of OpenAPI (JSON). GraphQL and write APIs are not called.
- Sign-in supports user name, password and one-time passwords (TOTP). SMS, push notifications and passkeys are not supported. TOTP has been tried only with the practice dummy, not with a real identity provider.
- People are assigned by site or by site/project. Pass criteria and notification targets are shared by all.
- Verified only against local practice environments, not against real platforms on OpenShift.
- Technology analysis: for targets with a screen URL, lists components and versions visible from outside and matches JavaScript libraries with a known version against published vulnerabilities. Most server-side components cannot be seen.
- Git repository analysis: register an https URL under "Git" to scan dependencies and secrets.
- Not yet available: a direct connection to a data catalog (OpenMetadata).
- "Record with a browser" works only in a local start. Build the image first with `podman build -t localhost/yata-recorder recorder` (downloads the Playwright image, several GB). Rebuild it after `recorder/` changes.

## Documentation

| Chapter | Contents |
|---|---|
| [Why we built it](docs/why.en.md) | Reasons and principles |
| [Setup and operation](docs/setup.en.md) | Starting, sign-in, environment variables, ZAP updates, tests |
| [Running scans and reports](docs/testing.en.md) | Web screens, API, MCP, verdicts |
| [Data platform tests](docs/data-platform.en.md) | Kafka, Postgres, Iceberg, permission management |
| [Design](docs/design.md) (Japanese) | Overall design |

## References

| Technology | Used for |
|---|---|
| [Quarkus](https://quarkus.io/) | The application |
| [ZAP](https://www.zaproxy.org/docs/) | Web screen scans |
| [Trivy](https://trivy.dev/), [cosign](https://docs.sigstore.dev/) | Image scans and signatures |
| [Apache Kafka security](https://kafka.apache.org/documentation/#security) | Kafka tests |
| [PostgreSQL](https://www.postgresql.org/docs/), [Apache Iceberg REST catalog](https://iceberg.apache.org/) | Data permission tests |
| [Keycloak](https://www.keycloak.org/documentation) | Sign-in |
| [Podman](https://podman.io/docs) | Runtime |
| [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) | Result export |

## License

See [LICENSE](LICENSE).
