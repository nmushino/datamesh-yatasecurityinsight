package io.quarkusdroneshop.yata.domain.finding;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * 今回の結果と、残っている指摘を比べる。
 * 「解消」にするのは、同じエンジンの同じ確認が実行され、前回の場所をすべて調べた場合だけ。それ以外は「未確認」。
 */
public record Diff(List<OpenFinding> added, List<OpenFinding> continuing, List<OpenFinding> resolved,
                   List<OpenFinding> unconfirmed) {

    public static Diff of(List<OpenFinding> open, List<EngineResult> results) {
        Map<String, EngineResult> byEngine = results.stream()
                .collect(Collectors.toMap(EngineResult::engine, Function.identity()));
        List<OpenFinding> added = new ArrayList<>();
        List<OpenFinding> continuing = new ArrayList<>();
        List<OpenFinding> resolved = new ArrayList<>();
        List<OpenFinding> unconfirmed = new ArrayList<>();
        for (EngineResult result : results) {
            for (Finding f : result.findings()) {
                boolean known = open.stream().anyMatch(o -> same(o, result.engine(), f));
                (known ? continuing : added).add(new OpenFinding(result.engine(), f, result.scope()));
            }
        }
        for (OpenFinding o : open) {
            EngineResult now = byEngine.get(o.engine());
            if (now != null && now.findings().stream().anyMatch(f -> same(o, now.engine(), f))) {
                continue;
            }
            (now != null && looked(now, o) ? resolved : unconfirmed).add(o);
        }
        return new Diff(added, continuing, resolved, unconfirmed);
    }

    private static boolean same(OpenFinding open, String engine, Finding finding) {
        return open.engine().equals(engine) && open.finding().fingerprint().equals(finding.fingerprint());
    }

    private static boolean looked(EngineResult now, OpenFinding before) {
        return now.scope().containsAll(before.scope()) && now.checks().stream()
                .filter(c -> c.id().equals(before.finding().checkId()))
                .map(CheckResult::status)
                .anyMatch(s -> s == Status.PASSED || s == Status.FAILED);
    }
}
