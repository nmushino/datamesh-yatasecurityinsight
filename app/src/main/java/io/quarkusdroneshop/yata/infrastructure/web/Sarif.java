package io.quarkusdroneshop.yata.infrastructure.web;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 今ある指摘 (新規、継続、未確認) を SARIF 2.1.0 の形にする。証拠の中身は出さない。 */
public final class Sarif {

    private Sarif() {}

    public static Map<String, Object> of(JsonNode diff) {
        Map<String, Object> rules = new LinkedHashMap<>();
        List<Object> results = new ArrayList<>();
        for (String state : List.of("added", "continuing", "unconfirmed")) {
            for (JsonNode item : diff.path(state)) {
                JsonNode f = item.path("finding");
                String rule = f.path("checkId").asText();
                String severity = f.path("severity").asText();
                String level = severity.equals("HIGH") ? "error" : severity.equals("MEDIUM") ? "warning" : "note";
                rules.putIfAbsent(rule, Map.of("id", rule));
                results.add(Map.of("ruleId", rule, "level", level,
                        "message", Map.of("text", f.path("summary").asText()),
                        "locations", List.of(Map.of("logicalLocations",
                                List.of(Map.of("fullyQualifiedName", f.path("location").asText())))),
                        "partialFingerprints", Map.of("yata/v1", f.path("fingerprint").asText()),
                        "properties", Map.of("engine", item.path("engine").asText(), "state", state)));
            }
        }
        return Map.of("$schema", "https://json.schemastore.org/sarif-2.1.0.json", "version", "2.1.0",
                "runs", List.of(Map.of("tool", Map.of("driver", Map.of("name", "Yata Security Insight",
                        "rules", List.copyOf(rules.values()))), "results", results)));
    }
}
