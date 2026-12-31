package io.quarkusdroneshop.yata.domain.verdict;

import java.util.List;

/** 対象の種類。必須の確認は種類で決まる。 */
public enum Kind {
    WEB(List.of("WEB-HEADERS", "WEB-CLICKJACKING", "WEB-COOKIE", "WEB-PII", "WEB-SERVER-VERSION",
            "WEB-ERROR-DISPLAY", "WEB-JS-LIB")),
    /** 呼ぶ API を保存してある対象だけ。 */
    API(List.of("API-ACCESS", "API-CORS", "API-PII", "API-ERROR", "API-CACHE", "API-NOSNIFF")),
    MCP(List.of("MCP-AUTH", "MCP-TOOLS", "MCP-DESCRIPTION", "MCP-PII", "MCP-ORIGIN")),
    POSTGRES(List.of("PG-AUTH-NONE", "PG-AUTH-BAD", "PG-TLS", "PG-AUTHZ-READ", "PG-AUTHZ-WRITE", "PG-AUTHZ-WIDE",
            "PG-PII-REACH")),
    ICEBERG(List.of("ICEBERG-AUTH-NONE", "ICEBERG-AUTH-BAD", "ICEBERG-TLS", "ICEBERG-AUTHZ-READ", "ICEBERG-PII-REACH",
            "ICEBERG-CREDENTIALS")),
    IMAGE(List.of("CONTAINER-VULN", "CONTAINER-EOL", "CONTAINER-SECRET", "IMAGE-SIGNATURE")),
    KAFKA(List.of("KAFKA-AUTH-NONE", "KAFKA-AUTH-BAD", "KAFKA-AUTH-EXPIRED", "KAFKA-AUTH-REVOKED",
            "KAFKA-AUTHZ-READ", "KAFKA-AUTHZ-WRITE", "KAFKA-AUTHZ-WIDE", "KAFKA-TLS", "KAFKA-SCHEMA",
            "KAFKA-PII-REACH", "KAFKA-AUTHZ-GROUP", "KAFKA-AUTHZ-CREATE", "KAFKA-AUTHZ-ALTER",
            "KAFKA-AUTHZ-DEFAULT", "KAFKA-AUTHZ-CLUSTER", "KAFKA-CFG-TLS-VERSION", "KAFKA-CFG-HOSTNAME",
            "KAFKA-CFG-AUTO-CREATE", "KAFKA-QUOTA")),
    /** Git リポジトリを登録した対象だけ。 */
    REPO(List.of("REPO-VULN", "REPO-SECRET")),
    /** OpenSCAP の結果を取り込んだ対象だけ。 */
    OS(List.of("OS-BASELINE"));

    private final List<String> requiredChecks;

    Kind(List<String> requiredChecks) {
        this.requiredChecks = requiredChecks;
    }

    public List<String> requiredChecks() {
        return requiredChecks;
    }
}
