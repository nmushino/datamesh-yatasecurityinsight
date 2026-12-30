package io.quarkusdroneshop.yata.infrastructure.engine;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.net.URI;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** API の試験の結果を、診断の指摘と確認にする。 */
public final class ApiScan {

    public static final String ENGINE = "api-probe";
    private static final String ACCESS = "API-ACCESS";

    private record Weakness(String check, String severity, String summary) {}

    private static final Map<String, Weakness> WEAKNESSES = new LinkedHashMap<>();

    static {
        WEAKNESSES.put("cors", new Weakness("API-CORS", "HIGH", "API が他のサイトからの読み取りを許可している"));
        WEAKNESSES.put("pii", new Weakness("API-PII", "MEDIUM", "API が個人情報らしい値を返す"));
        WEAKNESSES.put("error", new Weakness("API-ERROR", "MEDIUM", "API のエラーに内部の情報が出る"));
        WEAKNESSES.put("cache", new Weakness("API-CACHE", "LOW", "API のログイン後の応答が保存される"));
        WEAKNESSES.put("nosniff", new Weakness("API-NOSNIFF", "LOW", "API の応答に種類の推測を止める指定がない"));
    }

    private ApiScan() {}

    public static EngineResult run(String baseUrl, String ownerToken, ApiProbe.Plan plan, Function<String, String> env,
                                   String mode) throws InterruptedException {
        String started = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        try {
            EngineResult probed = result(plan, ApiProbe.run(baseUrl, ownerToken, plan, env), started, mode);
            // 追加の確認は、所有を確認できた後だけ
            ApiExtras extras = new ApiExtras();
            extras.tls(URI.create(baseUrl));
            extras.run(URI.create(baseUrl), plan, env);
            return with(probed, extras);
        } catch (IOException | IllegalArgumentException e) {
            List<CheckResult> checks = checkIds().stream()
                    .map(id -> new CheckResult(id, Status.ERROR, "API の試験を実行できません: " + e.getMessage())).toList();
            return new EngineResult(ENGINE, "1", null, mode, started, checks, List.of(), List.of(), List.of());
        }
    }

    private static EngineResult with(EngineResult r, ApiExtras extras) {
        List<CheckResult> checks = new ArrayList<>(r.checks());
        checks.addAll(extras.checks);
        List<Finding> findings = new ArrayList<>(r.findings());
        findings.addAll(extras.findings);
        List<String> scope = new ArrayList<>(r.scope());
        extras.findings.forEach(f -> scope.add(f.location()));
        return new EngineResult(r.engine(), r.engineVersion(), r.feedDate(), r.mode(), r.startedAt(), checks, findings,
                scope, r.subjects());
    }

    static List<String> checkIds() {
        List<String> ids = new ArrayList<>(List.of(ACCESS));
        WEAKNESSES.values().forEach(w -> ids.add(w.check()));
        return ids;
    }

    static EngineResult result(ApiProbe.Plan plan, ApiProbe.Result probed, String started, String mode) {
        Map<String, List<String>> allowed = new LinkedHashMap<>();
        plan.apis().forEach(a -> allowed.put(a.path(), a.allow()));
        List<Finding> findings = new ArrayList<>();
        for (ApiProbe.Cell c : probed.cells()) {
            if (c.status().equals("seen") && !allowed.get(c.path()).contains(c.role())) {
                findings.add(Finding.of(ENGINE, ACCESS, "HIGH", location(c.path()), "呼べてはいけない API を呼べる",
                        Map.of("principal", c.role())));
            }
        }
        for (ApiProbe.Issue issue : probed.issues()) {
            Weakness w = WEAKNESSES.get(issue.kind());
            findings.add(Finding.of(ENGINE, w.check(), w.severity(), location(issue.path()), w.summary(),
                    Map.of("roles", String.join(", ", issue.roles()))));
        }
        // ログインできない、呼び出しの制限にかかった場合は、呼べないことを確かめたことにしない
        boolean unverified = probed.cells().stream()
                .anyMatch(c -> c.status().equals("nologin") || c.status().equals("limited"));
        List<CheckResult> checks = checkIds().stream().map(id -> {
            if (findings.stream().anyMatch(f -> f.checkId().equals(id))) {
                return new CheckResult(id, Status.FAILED, findings.stream().filter(f -> f.checkId().equals(id))
                        .findFirst().orElseThrow().summary());
            }
            return unverified ? new CheckResult(id, Status.ERROR, "ログインできない役割か、呼び出しの制限にかかった API があります")
                    : new CheckResult(id, Status.PASSED, null);
        }).toList();
        return new EngineResult(ENGINE, "1", null, mode, started, checks, findings,
                plan.apis().stream().map(a -> location(a.path())).toList(), List.of());
    }

    private static String location(String path) {
        return "api://GET" + path;
    }
}
