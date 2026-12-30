package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.quarkusdroneshop.yata.domain.verdict.Inputs;
import io.quarkusdroneshop.yata.domain.verdict.Kind;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.Status;
import java.util.List;
import org.junit.jupiter.api.Test;

class ApiScanTest {

    private static final ApiProbe.Plan PLAN = new ApiProbe.Plan(null, List.of(),
            List.of(new ApiProbe.Endpoint("/a", List.of("管理者"))));
    private static final String NOW = "2026-12-31T00:00:00Z";

    private static ApiProbe.Cell cell(String role, String status) {
        return new ApiProbe.Cell("/a", role, status);
    }

    @Test
    void forbiddenCallAndWeaknessBecomeFindingsWithTheAgreedSeverity() {
        var result = ApiScan.result(PLAN, new ApiProbe.Result(List.of(cell("一般", "seen"), cell("管理者", "seen")),
                List.of(new ApiProbe.Issue("/a", "cors", List.of("一般")),
                        new ApiProbe.Issue("/a", "cache", List.of("一般")))), NOW, "local");
        Inputs.validated(List.of(result));
        assertEquals(List.of("API-ACCESS HIGH", "API-CORS HIGH", "API-CACHE LOW"),
                result.findings().stream().map(f -> f.checkId() + " " + f.severity()).toList());
        assertEquals(Kind.API.requiredChecks(), result.checks().stream().map(CheckResult::id)
                .sorted((a, b) -> Kind.API.requiredChecks().indexOf(a) - Kind.API.requiredChecks().indexOf(b)).toList());
    }

    @Test
    void roleThatCouldNotSignInIsNotTreatedAsPassed() {
        var result = ApiScan.result(PLAN, new ApiProbe.Result(List.of(cell("一般", "nologin")), List.of()), NOW, "local");
        assertEquals(6, result.checks().stream().filter(c -> c.status() == Status.ERROR).count());
    }

    @Test
    void probeThatCannotRunIsAnError() throws InterruptedException {
        var result = ApiScan.run("http://127.0.0.1:1", "t", PLAN, k -> null, "local");
        assertEquals(6, result.checks().stream().filter(c -> c.status() == Status.ERROR).count());
    }
}
