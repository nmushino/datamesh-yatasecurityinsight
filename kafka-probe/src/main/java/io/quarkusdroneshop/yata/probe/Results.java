package io.quarkusdroneshop.yata.probe;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Reach;
import io.quarkusdroneshop.yata.model.Status;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 確認ごとの小さな結果を集めて、状態を決める。 */
final class Results {

    static final String ENGINE = "kafka-probe";

    static final List<String> CHECK_IDS = List.of("KAFKA-AUTH-NONE", "KAFKA-AUTH-BAD", "KAFKA-AUTH-EXPIRED",
            "KAFKA-AUTH-REVOKED", "KAFKA-AUTHZ-READ", "KAFKA-AUTHZ-WRITE", "KAFKA-AUTHZ-WIDE", "KAFKA-TLS",
            "KAFKA-SCHEMA", "KAFKA-PII-REACH",
            "KAFKA-AUTHZ-GROUP", "KAFKA-AUTHZ-CREATE", "KAFKA-AUTHZ-ALTER",
            "KAFKA-AUTHZ-DEFAULT", "KAFKA-AUTHZ-CLUSTER", "KAFKA-CFG-TLS-VERSION", "KAFKA-CFG-HOSTNAME",
            "KAFKA-CFG-AUTO-CREATE", "KAFKA-QUOTA");

    private record Outcome(Status status, String reason) {}

    private final Map<String, List<Outcome>> outcomes = new LinkedHashMap<>();
    private final List<Finding> findings = new ArrayList<>();
    private String controlFailure;
    private final List<Reach> reach = new ArrayList<>();

    void reach(String topic, boolean pii, String role, boolean mayRead, boolean mayWrite, Boolean read, Boolean write) {
        reach.add(new Reach(topic, pii, role, mayRead, mayWrite, read, write));
    }

    List<Reach> reach() {
        return List.copyOf(reach);
    }

    void pass(String checkId) {
        add(checkId, Status.PASSED, null);
    }

    void error(String checkId, String reason) {
        add(checkId, Status.ERROR, reason);
    }

    void notRun(String checkId, String reason) {
        add(checkId, Status.NOT_RUN, reason);
    }

    void fail(String checkId, String severity, String location, String summary, Map<String, Object> evidence) {
        add(checkId, Status.FAILED, summary);
        Finding finding = Finding.of(ENGINE, checkId, severity, location, summary, evidence);
        if (findings.stream().noneMatch(f -> f.fingerprint().equals(finding.fingerprint()))) {
            findings.add(finding);
        }
    }

    /** 対照確認が失敗したら、「拒否された」という結果は意味を持たない。 */
    void controlFailed(String reason) {
        controlFailure = controlFailure == null ? reason : controlFailure + " / " + reason;
    }

    private void add(String checkId, Status status, String reason) {
        outcomes.computeIfAbsent(checkId, k -> new ArrayList<>()).add(new Outcome(status, reason));
    }

    /**
     * FAILED、ERROR、NOT_RUN、PASSED の順に優先する。一部の方式だけ試せなかった場合を合格にしない。
     * 対照確認が失敗していれば、PASSED は ERROR にする。見つけた穴は FAILED のまま残す。
     */
    List<CheckResult> checks() {
        List<CheckResult> checks = new ArrayList<>();
        for (String id : CHECK_IDS) {
            List<Outcome> list = outcomes.getOrDefault(id, List.of());
            Status status = list.isEmpty() ? Status.NOT_RUN
                    : first(list, Status.FAILED) ? Status.FAILED
                    : first(list, Status.ERROR) ? Status.ERROR
                    : first(list, Status.NOT_RUN) ? Status.NOT_RUN : Status.PASSED;
            Status decided = status;
            String reason = list.stream().filter(o -> o.status() == decided && o.reason() != null)
                    .map(Outcome::reason).distinct().reduce((a, b) -> a + " / " + b).orElse(null);
            if (status == Status.PASSED && controlFailure != null) {
                status = Status.ERROR;
                reason = "対照確認が失敗しました: " + controlFailure;
            }
            checks.add(new CheckResult(id, status, reason));
        }
        return checks;
    }

    private static boolean first(List<Outcome> list, Status status) {
        return list.stream().anyMatch(o -> o.status() == status);
    }

    List<Finding> findings() {
        return List.copyOf(findings);
    }
}
