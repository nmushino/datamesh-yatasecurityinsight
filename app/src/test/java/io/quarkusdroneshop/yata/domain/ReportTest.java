package io.quarkusdroneshop.yata.domain;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkusdroneshop.yata.domain.finding.Diff;
import io.quarkusdroneshop.yata.domain.report.Report;
import io.quarkusdroneshop.yata.domain.verdict.Judge;
import io.quarkusdroneshop.yata.domain.verdict.Kind;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ReportTest {

    private static Finding wide(String principal) {
        return Finding.of("kafka-probe", "KAFKA-AUTHZ-WIDE", "HIGH", "kafka://acl/topic/*", "広い許可",
                Map.of("principal", principal));
    }

    @Test
    void namesTheUserOfEachPlaceSoSamePlacesCanBeToldApart() {
        var result = new EngineResult("kafka-probe", "1", null, "local", "2026-12-30T11:00:00Z",
                List.of(new CheckResult("KAFKA-AUTHZ-WIDE", Status.FAILED, null)),
                List.of(wide("User:a"), wide("User:CN=a")), List.of("kafka:cluster"), List.of());
        Diff diff = Diff.of(List.of(), List.of(result));
        var verdict = Judge.judge(Set.of(Kind.KAFKA), true, List.of(result), List.of(), JudgeTest.NOW);
        String html = Report.html("R-1", "t", "2026-12-30T12:00:00Z", verdict, diff, List.of(result));
        assertTrue(html.contains("kafka://acl/topic/* (利用者: User:a)"));
        assertTrue(html.contains("kafka://acl/topic/* (利用者: User:CN=a)"));
    }
}
