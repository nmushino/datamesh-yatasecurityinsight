package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.quarkusdroneshop.yata.model.Status;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class LoadGuardTest {

    private static final ApiProbe.Plan PLAN = new ApiProbe.Plan(null,
            List.of(new ApiProbe.Role("admin", null, null, "YATA_SECRET_T")),
            List.of(new ApiProbe.Endpoint("/api/users", List.of("admin"))));

    private static Status status(int anonymous, String check) {
        var tally = new LoadGuard.Tally();
        LoadGuard.count(tally, false, anonymous, false);
        Map<String, LoadGuard.Tally> tallies = new LinkedHashMap<>();
        tallies.put("/api/users 未ログイン", tally);
        return LoadGuard.result(PLAN, tallies, "2026-12-31T00:00:00+09:00", "local", "", "http://localhost").checks()
                .stream().filter(c -> c.id().equals(check)).findFirst().orElseThrow().status();
    }

    @Test
    void anAllowedAnswerUnderLoadIsAFailure() {
        assertEquals(Status.FAILED, status(200, "API-LOAD-FAILOPEN"));
        assertEquals(Status.PASSED, status(401, "API-LOAD-FAILOPEN"));
    }

    @Test
    void noAnswerIsNotARefusal() {
        assertEquals(Status.ERROR, status(0, "API-LOAD-FAILOPEN"));
    }
}
