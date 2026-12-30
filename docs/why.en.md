# Why we built it

[日本語](why.md) | **English**

[Back to README](../README.en.md)

In a data mesh platform, data flows across domains and sites not only through web screens and APIs but also through
Kafka topics, databases and Iceberg tables. **If permissions are missing in just one place, the data can be read there.**
We built Yata because of the following three problems.

## 1. There is no tool that confirms a Kafka-centred data mesh platform is secure

Kafka has authentication, ACLs and TLS. But being configured and being effective are different things.
"Can a user without permission really not read it?" and "Can a disabled user really no longer use it?" can only be
answered by connecting and confirming that access is refused.

Yata places decoy data in test topics and actually tries with users that have no permission, disabled users and
expired credentials. It also checks whether topics without ACLs are exposed, whether administrative permissions are
too wide, and whether broker settings are weak.

## 2. There is no way to confirm that data stays protected between integrations

The same personal data ends up in the source topic, the dead-letter topic (DLQ), databases, Iceberg tables and APIs.
Protecting the source is not enough if a copy has loose permissions. Every new integration adds places.

Yata records who may read in a permission table, checks what each role can actually reach, and shows it next to the
expectation (access matrix). It groups places holding the same data to show differences between them, and notifies you
when the reach grows compared with the previous run.

## 3. We found nothing that inspects web, API and data platforms together

Screens, APIs, images, Kafka and databases are usually checked with separate tools, with different result formats and
pass criteria. That makes it hard to decide whether the whole is fit to release.

Yata brings the results for screens, APIs, MCP servers, container images, Kafka, Postgres and Iceberg into one verdict
and one report. Places it could not check are not passed; they remain listed as not checked.

## Principles

- **Test only targets you are permitted to test.** Without the matching ownership value on the target, nothing is scanned.
- **Write no attack code.** We confirm that access is refused. No evasion of detection.
- **Keep no values.** Reports and evidence hold locations and counts (screen captures only for test environments where you opt in).
- **Never pass what was not checked.**

> "There is no tool" and "we found nothing" reflect our understanding when we built it. We have not surveyed every product.
