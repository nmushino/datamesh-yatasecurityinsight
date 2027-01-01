package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@code roxctl image scan --output json} を取り込む。
 * この出力にはイメージ名も脆弱性情報の日付もないので、呼ぶ側が指定する。
 * サポート切れと秘密情報は、この出力からは分からないので「未実施」にする。
 */
public final class Rhacs {

    private static final String ENGINE = "rhacs";

    private Rhacs() {}

    public static EngineResult parse(JsonNode scan, String target, String digest, String mode, String startedAt,
                                     String feedDate) {
        JsonNode result = scan.path("result");
        JsonNode total = result.path("summary").path("TOTAL-VULNERABILITIES");
        JsonNode list = result.path("vulnerabilities");
        // 件数があるのに一覧がない出力を「指摘なし」にしない
        if (!total.isInt() || (total.asInt() > 0 && (!list.isArray() || list.isEmpty()))) {
            throw new IllegalArgumentException("roxctl image scan の JSON ではありません");
        }
        List<Finding> findings = new ArrayList<>();
        for (JsonNode v : list) {
            String component = v.path("componentName").asText();
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("component", component);
            evidence.put("cve", v.path("cveId").asText());
            evidence.put("installed", v.path("componentVersion").asText());
            evidence.put("fixed", v.path("componentFixedVersion").asText(""));
            String severity = switch (v.path("cveSeverity").asText()) {
                case "CRITICAL", "IMPORTANT" -> "HIGH";
                case "MODERATE" -> "MEDIUM";
                case "LOW" -> "LOW";
                default -> throw new IllegalArgumentException("知らない重要度です");
            };
            Finding f = Finding.of(ENGINE, "CONTAINER-VULN", severity, "pkg://" + component,
                    "コンポーネントに公表済みの脆弱性がある", evidence);
            if (findings.stream().noneMatch(o -> o.fingerprint().equals(f.fingerprint()))) {
                findings.add(f);
            }
        }
        String unknown = "roxctl image scan の出力からは分かりません";
        return new EngineResult(ENGINE, "unknown", feedDate, mode, startedAt,
                List.of(new CheckResult("CONTAINER-VULN", findings.isEmpty() ? Status.PASSED : Status.FAILED, null),
                        new CheckResult("CONTAINER-EOL", Status.NOT_RUN, unknown),
                        new CheckResult("CONTAINER-SECRET", Status.NOT_RUN, unknown)),
                findings, List.of("image:" + target), digest == null ? List.of() : List.of(digest));
    }
}
