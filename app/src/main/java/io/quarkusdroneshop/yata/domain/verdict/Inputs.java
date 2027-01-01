package io.quarkusdroneshop.yata.domain.verdict;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** 取り込む結果を確かめる。欠けた形の結果を「指摘なし」として扱わないため。 */
public final class Inputs {

    private static final Set<String> SEVERITIES = Set.of("HIGH", "MEDIUM", "LOW");

    private Inputs() {}

    public static List<EngineResult> validated(List<EngineResult> results) {
        Set<String> engines = new HashSet<>();
        for (EngineResult r : results) {
            require(r.engine() != null && r.startedAt() != null && r.checks() != null && !r.checks().isEmpty()
                    && r.findings() != null && r.scope() != null && r.subjects() != null, "結果の項目が足りません");
            require(engines.add(r.engine()), "同じエンジンの結果が2つあります: " + r.engine());
            require("local".equals(r.mode()) || "official".equals(r.mode()), r.engine() + ": mode が不正です");
            OffsetDateTime.parse(r.startedAt());
            if (r.feedDate() != null) {
                OffsetDateTime.parse(r.feedDate());
            }
            for (CheckResult c : r.checks()) {
                require(c.id() != null && c.status() != null, r.engine() + ": 確認の項目が足りません");
                require(c.status() != Status.FAILED
                        || r.findings().stream().anyMatch(f -> f.checkId().equals(c.id())),
                        r.engine() + ": 不合格なのに指摘がありません: " + c.id());
            }
            for (Finding f : r.findings()) {
                require(f.checkId() != null && f.location() != null && f.fingerprint() != null && f.evidence() != null
                        && f.severity() != null && SEVERITIES.contains(f.severity()),
                        r.engine() + ": 指摘の項目が不正です");
            }
        }
        return sameImage(results);
    }

    /** 署名を確かめたイメージと、コンポーネントを調べたイメージが同じと確認できなければ、署名の確認は失敗にする。 */
    private static List<EngineResult> sameImage(List<EngineResult> results) {
        List<EngineResult> scanners = results.stream()
                .filter(r -> r.engine().equals("trivy") || r.engine().equals("rhacs")).toList();
        List<EngineResult> out = new ArrayList<>();
        for (EngineResult r : results) {
            boolean mismatch = r.engine().equals("cosign") && scanners.stream()
                    .anyMatch(s -> r.subjects().isEmpty() || !s.subjects().containsAll(r.subjects()));
            if (mismatch) {
                out.add(new EngineResult(r.engine(), r.engineVersion(), r.feedDate(), r.mode(), r.startedAt(),
                        List.of(new CheckResult("IMAGE-SIGNATURE", Status.ERROR,
                                "コンポーネントを調べたイメージと同じものか確認できません")),
                        List.of(), r.scope(), r.subjects(), r.coverage(),
                        r.reach()));
            } else {
                out.add(r);
            }
        }
        return out;
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException(message);
        }
    }
}
