package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 他の道具の SARIF 2.1.0 を取り込む。読むのはルール、重要度、場所だけ。
 * 指摘の本文 (message) とコードの抜き出し (snippet) は、値を含むことがあるので読まない。
 */
public final class SarifImport {

    private static final String ENGINE = "sarif";
    private static final String CHECK = "SARIF-FINDING";

    private SarifImport() {}

    public static EngineResult parse(JsonNode sarif, String mode, String scannedAt) {
        JsonNode runs = sarif.path("runs");
        if (!"2.1.0".equals(sarif.path("version").asText()) || !runs.isArray() || runs.isEmpty()) {
            throw new IllegalArgumentException("SARIF 2.1.0 のファイルではありません");
        }
        List<Finding> findings = new ArrayList<>();
        Set<String> scope = new LinkedHashSet<>();
        Set<String> seen = new LinkedHashSet<>();
        for (JsonNode run : runs) {
            String tool = run.path("tool").path("driver").path("name").asText();
            // 結果の一覧がない実行を「指摘なし」にしない
            if (tool.isEmpty() || !run.path("results").isArray()) {
                throw new IllegalArgumentException("道具の名前か、結果の一覧がありません");
            }
            scope.add("sarif:" + tool);
            Map<String, JsonNode> rules = new LinkedHashMap<>();
            run.path("tool").path("driver").path("rules").forEach(r -> rules.put(r.path("id").asText(), r));
            for (JsonNode result : run.path("results")) {
                String kind = result.path("kind").asText("fail");
                if (!kind.equals("fail") && !kind.equals("open") && !kind.equals("review")) {
                    continue;
                }
                String id = result.path("ruleId").asText(result.path("rule").path("id").asText("unknown"));
                JsonNode rule = rules.get(id);
                JsonNode at = result.path("locations").path(0).path("physicalLocation");
                String uri = at.path("artifactLocation").path("uri").asText("-");
                int line = at.path("region").path("startLine").asInt(0);
                Map<String, Object> evidence = new LinkedHashMap<>();
                evidence.put("component", id);
                evidence.put("tool", tool);
                String summary = rule == null ? id : rule.path("shortDescription").path("text").asText(id);
                Finding f = Finding.of(ENGINE, CHECK, severity(result, rule),
                        "sarif://" + tool + "/" + uri + (line > 0 ? ":" + line : ""), summary, evidence);
                if (seen.add(f.fingerprint())) {
                    findings.add(f);
                }
            }
        }
        return new EngineResult(ENGINE, "unknown", null, mode, scannedAt,
                List.of(new CheckResult(CHECK, findings.isEmpty() ? Status.PASSED : Status.FAILED, null)),
                findings, List.copyOf(scope), List.of());
    }

    private static String severity(JsonNode result, JsonNode rule) {
        double score = rule == null ? -1 : rule.path("properties").path("security-severity").asDouble(-1);
        if (score >= 0) {
            return score >= 7 ? "HIGH" : score >= 4 ? "MEDIUM" : "LOW";
        }
        String level = result.path("level").asText(
                rule == null ? "warning" : rule.path("defaultConfiguration").path("level").asText("warning"));
        return level.equals("error") ? "HIGH" : level.equals("warning") ? "MEDIUM" : "LOW";
    }
}
