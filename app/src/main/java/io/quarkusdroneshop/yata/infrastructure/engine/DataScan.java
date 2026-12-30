package io.quarkusdroneshop.yata.infrastructure.engine;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Postgres と Iceberg の試験の結果をまとめる。 */
final class DataScan {

    private final String engine;
    private final String mode;
    private final String started = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
    private final Map<String, Finding> findings = new LinkedHashMap<>();
    final List<String> unverified = new ArrayList<>();

    DataScan(String engine, String mode) {
        this.engine = engine;
        this.mode = mode;
    }

    void add(String check, String severity, String location, String summary, Map<String, Object> evidence) {
        Finding f = Finding.of(engine, check, severity, location, summary, evidence);
        findings.putIfAbsent(f.fingerprint(), f);
    }

    EngineResult result(List<String> ids, List<String> scope) {
        List<Finding> found = List.copyOf(findings.values());
        List<CheckResult> checks = ids.stream().map(id -> {
            var first = found.stream().filter(f -> f.checkId().equals(id)).findFirst();
            if (first.isPresent()) {
                return new CheckResult(id, Status.FAILED, first.get().summary());
            }
            return unverified.isEmpty() ? new CheckResult(id, Status.PASSED, null)
                    : new CheckResult(id, Status.ERROR, String.join("、", unverified));
        }).toList();
        return new EngineResult(engine, "1", null, mode, started, checks, found, scope, List.of());
    }

    EngineResult failed(List<String> ids, String reason) {
        return new EngineResult(engine, "1", null, mode, started,
                ids.stream().map(id -> new CheckResult(id, Status.ERROR, reason)).toList(), List.of(), List.of(),
                List.of());
    }

    static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException(message);
        }
    }

    static boolean secret(String name) {
        return name != null && name.matches("YATA_SECRET_[A-Z0-9_]+");
    }
}
