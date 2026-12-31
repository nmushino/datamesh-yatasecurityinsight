package io.quarkusdroneshop.yata.domain.verdict;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.quarkusdroneshop.yata.model.EngineResult;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class CarryTest {

    private static EngineResult result(String engine) {
        return new EngineResult(engine, "1", null, "local", "2026-12-31T00:00:00Z", List.of(), List.of(), List.of(),
                List.of());
    }

    @Test
    void keepsOnlyOtherKindsThatAreStillConfigured() {
        var carried = Carry.of(List.of(result("zap"), result("trivy"), result("openscap"), result("postgres-probe")),
                Set.of("web", "image"));
        assertEquals(List.of("zap"), carried.stream().map(EngineResult::engine).toList());
    }
}
