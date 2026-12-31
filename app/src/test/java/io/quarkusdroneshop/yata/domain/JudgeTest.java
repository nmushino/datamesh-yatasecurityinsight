package io.quarkusdroneshop.yata.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkusdroneshop.yata.domain.finding.Diff;
import io.quarkusdroneshop.yata.domain.finding.OpenFinding;
import io.quarkusdroneshop.yata.domain.report.Report;
import io.quarkusdroneshop.yata.domain.verdict.Inputs;
import io.quarkusdroneshop.yata.domain.verdict.Judge;
import io.quarkusdroneshop.yata.domain.verdict.Kind;
import io.quarkusdroneshop.yata.domain.verdict.Verdict;
import io.quarkusdroneshop.yata.domain.verdict.Verdict.Outcome;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class JudgeTest {

    static final OffsetDateTime NOW = OffsetDateTime.parse("2026-12-30T12:00:00Z");
    static final Set<Kind> IMAGE = Set.of(Kind.IMAGE);

    static Finding finding(String severity, String component) {
        return Finding.of("trivy", "CONTAINER-VULN", severity, "pkg://" + component, "脆弱性",
                Map.of("component", component, "cve", "CVE-1"));
    }

    static EngineResult trivy(String mode, String feedDate, Finding... findings) {
        List<CheckResult> checks = new ArrayList<>();
        checks.add(new CheckResult("CONTAINER-VULN", findings.length == 0 ? Status.PASSED : Status.FAILED, null));
        checks.add(new CheckResult("CONTAINER-EOL", Status.PASSED, null));
        checks.add(new CheckResult("CONTAINER-SECRET", Status.PASSED, null));
        return new EngineResult("trivy", "1", feedDate, mode, "2026-12-30T11:00:00Z", checks, List.of(findings),
                List.of("image:app"), List.of("sha256:aa"));
    }

    static EngineResult cosign(Status status) {
        return new EngineResult("cosign", "1", null, "official", "2026-12-30T11:00:00Z",
                List.of(new CheckResult("IMAGE-SIGNATURE", status, null)),
                status == Status.FAILED ? List.of(Finding.of("cosign", "IMAGE-SIGNATURE", "HIGH", "image://app",
                        "署名なし", Map.of())) : List.of(),
                List.of("image:app"), List.of("sha256:aa"));
    }

    private static Outcome outcome(List<EngineResult> results) {
        return Judge.judge(IMAGE, false, Inputs.validated(results), List.of(), NOW).outcome();
    }

    private static final String FRESH = "2026-12-29T12:00:00Z";

    @Test
    void passesOnlyWhenEverythingRanAndNoHighFinding() {
        assertEquals(Outcome.PASS, outcome(List.of(trivy("official", FRESH), cosign(Status.PASSED))));
        assertEquals(Outcome.PASS,
                outcome(List.of(trivy("official", FRESH, finding("MEDIUM", "a")), cosign(Status.PASSED))));
        assertEquals(Outcome.FAIL,
                outcome(List.of(trivy("official", FRESH, finding("HIGH", "a")), cosign(Status.PASSED))));
    }

    @Test
    void unverifiedSignatureFails() {
        assertEquals(Outcome.FAIL, outcome(List.of(trivy("official", FRESH))));
        assertEquals(Outcome.FAIL, outcome(List.of(trivy("official", FRESH), cosign(Status.ERROR))));
    }

    @Test
    void missingKafkaResultAndOldDataAreUndetermined() {
        assertEquals(Outcome.UNDETERMINED,
                Judge.judge(Set.of(Kind.KAFKA), false, List.of(), List.of(), NOW).outcome());
        assertEquals(Outcome.UNDETERMINED,
                outcome(List.of(trivy("official", "2026-12-27T12:00:00Z"), cosign(Status.PASSED))));
        assertEquals(Outcome.UNDETERMINED, outcome(List.of(trivy("official", null), cosign(Status.PASSED))));
        assertEquals(Outcome.UNDETERMINED, Judge.judge(IMAGE, false,
                List.of(trivy("official", FRESH), cosign(Status.PASSED)), List.of(), NOW.plusDays(8)).outcome());
    }

    @Test
    void localIsAlwaysReference() {
        assertEquals(Outcome.REFERENCE_OK, Judge.judge(IMAGE, true,
                List.of(trivy("official", FRESH), cosign(Status.PASSED)), List.of(), NOW).outcome());
        assertEquals(Outcome.REFERENCE_OK, outcome(List.of(trivy("local", FRESH), cosign(Status.PASSED))));
        assertEquals(Outcome.REFERENCE_PROBLEM,
                outcome(List.of(trivy("local", FRESH, finding("HIGH", "a")), cosign(Status.PASSED))));
        // 情報が古いだけの場合は、「問題あり」と分ける
        assertEquals(Outcome.REFERENCE_UNDETERMINED,
                outcome(List.of(trivy("local", null), cosign(Status.PASSED))));
    }

    @Test
    void unconfirmedHighFindingBlocksPass() {
        var open = List.of(new OpenFinding("trivy", finding("HIGH", "a"), List.of("image:app")));
        assertEquals(Outcome.UNDETERMINED, Judge.judge(IMAGE, false,
                List.of(trivy("official", FRESH), cosign(Status.PASSED)), open, NOW).outcome());
    }

    @Test
    void signatureOfAnotherImageDoesNotCount() {
        EngineResult other = new EngineResult("cosign", "1", null, "official", "2026-12-30T11:00:00Z",
                List.of(new CheckResult("IMAGE-SIGNATURE", Status.PASSED, null)), List.of(), List.of("image:app"),
                List.of("sha256:bb"));
        assertEquals(Outcome.FAIL, outcome(List.of(trivy("official", FRESH), other)));
    }

    @Test
    void rejectsBrokenInput() {
        EngineResult noFinding = new EngineResult("trivy", "1", FRESH, "official", "2026-12-30T11:00:00Z",
                List.of(new CheckResult("CONTAINER-VULN", Status.FAILED, null)), List.of(), List.of(), List.of());
        assertThrows(IllegalArgumentException.class, () -> Inputs.validated(List.of(noFinding)));
        assertThrows(IllegalArgumentException.class,
                () -> Inputs.validated(List.of(trivy("official", FRESH), trivy("official", FRESH))));
    }

    @Test
    void resolvedOnlyWhenTheSamePlaceWasChecked() {
        var open = List.of(new OpenFinding("trivy", finding("HIGH", "a"), List.of("image:app")));
        assertEquals(1, Diff.of(open, List.of(trivy("official", FRESH))).resolved().size());
        assertEquals(1, Diff.of(open, List.of(cosign(Status.PASSED))).unconfirmed().size());
        var wider = List.of(new OpenFinding("trivy", finding("HIGH", "a"), List.of("image:app", "image:other")));
        assertEquals(1, Diff.of(wider, List.of(trivy("official", FRESH))).unconfirmed().size());
        assertEquals(1, Diff.of(open, List.of(trivy("official", FRESH, finding("HIGH", "a")))).continuing().size());
    }

    @Test
    void reportEscapesTextFromEngines() {
        var results = List.of(trivy("official", FRESH, finding("HIGH", "<script>x</script>")));
        Diff diff = Diff.of(List.of(), results);
        Verdict verdict = Judge.judge(IMAGE, false, results, List.of(), NOW);
        String html = Report.html("R-1", "<img>", "now", verdict, diff, results);
        assertTrue(!html.contains("<script>") && !html.contains("<img>") && html.contains("&lt;script&gt;"));
        assertTrue(html.contains("F01") && html.contains("直し方") && html.contains("調べていない範囲"));
        assertTrue(Report.decorate(html, "<i>").contains("<h1>&lt;i&gt;</h1>"));
    }
}
