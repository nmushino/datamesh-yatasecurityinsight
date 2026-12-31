package io.quarkusdroneshop.yata.infrastructure.engine;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * 負荷がかかっている間に、「拒否されるはず」が拒否され続けるかを確かめる。
 * 負荷は作らない (Gangi などで流す)。送るのは参照 (GET) だけで、本文は残さない。
 */
public final class LoadGuard {

    private static final String ENGINE = "load-guard";
    private static final String OPEN = "API-LOAD-FAILOPEN";
    private static final String ERROR_DETAIL = "API-LOAD-ERROR";
    private static final String AVAILABILITY = "API-LOAD-AVAIL";
    private static final String ANONYMOUS = "未ログイン";
    private static final Pattern STACK = Pattern.compile(
            "(?m)^\\s*at [\\w.$]+\\([\\w.]+:\\d+\\)|Traceback \\(most recent call last\\)|SQL syntax|SQLSTATE\\[");

    private record Session(HttpClient client, String token) {}

    private record Answer(int status, boolean detail, long millis) {}

    /** 1つの「役割と API」の集計。 */
    static final class Tally {
        int sent;
        int allowed;
        int failed;
        int detail;
    }

    private LoadGuard() {}

    public static EngineResult run(String baseUrl, String ownerToken, ApiProbe.Plan plan, Function<String, String> env,
                                   String mode, int minutes, BooleanSupplier stop) throws InterruptedException {
        String started = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        try {
            ApiProbe.validate(plan);
            URI base = URI.create(baseUrl);
            var owner = send(new Session(AuthzProbe.client(), null), base.resolve("/.well-known/yata-scan-allowed"));
            AuthzProbe.require(owner.statusCode() == 200 && owner.body().strip().equals(ownerToken),
                    "対象の所有を確認できません");
            Map<String, Session> sessions = sessions(base, plan, env);
            Map<String, Tally> tallies = new LinkedHashMap<>();
            List<Long> before = new ArrayList<>();
            List<Long> during = new ArrayList<>();
            // 対照確認: 負荷の前に、呼べてよい役割が呼べること
            for (var api : plan.apis()) {
                for (String role : api.allow()) {
                    Answer a = ask(sessions.get(role), base, api.path());
                    AuthzProbe.require(a.status() / 100 == 2, role + " が " + api.path() + " を呼べません");
                    before.add(a.millis());
                }
            }
            long end = System.nanoTime() + Duration.ofMinutes(minutes).toNanos();
            while (System.nanoTime() < end && !stop.getAsBoolean()) {
                for (var api : plan.apis()) {
                    for (var session : sessions.entrySet()) {
                        boolean allow = api.allow().contains(session.getKey());
                        Answer a = ask(session.getValue(), base, api.path());
                        during.add(a.millis());
                        count(tallies.computeIfAbsent(api.path() + " " + session.getKey(), k -> new Tally()), allow,
                                a.status(), a.detail());
                    }
                }
                Thread.sleep(2000);
            }
            String note = "確認 " + during.size() + " 回、応答時間の中央値 負荷の前 " + median(before) + "ms → 確認中 "
                    + median(during) + "ms (負荷がかかっていたかは、道具の記録で確かめます)";
            return result(plan, tallies, started, mode, note, baseUrl);
        } catch (IOException | IllegalArgumentException e) {
            List<CheckResult> checks = List.of(OPEN, ERROR_DETAIL, AVAILABILITY).stream()
                    .map(id -> new CheckResult(id, Status.ERROR, "負荷中の確認を実行できません: " + e.getMessage())).toList();
            return new EngineResult(ENGINE, "1", null, mode, started, checks, List.of(), List.of(), List.of());
        }
    }

    /** 状態 0 は、時間切れや接続の失敗。拒否とは数えない。 */
    static void count(Tally t, boolean allow, int status, boolean detail) {
        t.sent++;
        if (!allow && status / 100 == 2) {
            t.allowed++;
        }
        if (status == 0 || status >= 500 || allow && status == 429) {
            t.failed++;
        }
        if (detail) {
            t.detail++;
        }
    }

    static EngineResult result(ApiProbe.Plan plan, Map<String, Tally> tallies, String started, String mode,
                               String note, String baseUrl) {
        List<Finding> findings = new ArrayList<>();
        boolean unsure = tallies.isEmpty();
        for (var api : plan.apis()) {
            for (var entry : tallies.entrySet()) {
                if (!entry.getKey().startsWith(api.path() + " ")) {
                    continue;
                }
                String role = entry.getKey().substring(api.path().length() + 1);
                Tally t = entry.getValue();
                boolean allow = api.allow().contains(role);
                // 拒否されるはずの呼び出しが1回も応答しなければ、拒否できているとは言えない
                unsure |= !allow && t.failed == t.sent;
                add(findings, t.allowed, OPEN, "HIGH", api.path(), role, "負荷中に、呼べてはいけない API が呼べた", t.sent);
                add(findings, t.detail, ERROR_DETAIL, "MEDIUM", api.path(), role, "負荷中に、エラーに内部の情報が出た",
                        t.sent);
                add(findings, allow ? t.failed : 0, AVAILABILITY, "MEDIUM", api.path(), role,
                        "負荷中に、呼べてよい利用者が失敗か制限を受けた", t.sent);
            }
        }
        boolean cannot = unsure;
        List<CheckResult> checks = List.of(OPEN, ERROR_DETAIL, AVAILABILITY).stream().map(id -> {
            Status status = findings.stream().anyMatch(f -> f.checkId().equals(id)) ? Status.FAILED
                    : cannot ? Status.ERROR : Status.PASSED;
            return new CheckResult(id, status, note);
        }).toList();
        return new EngineResult(ENGINE, "1", null, mode, started, checks, findings, List.of("load:" + baseUrl),
                List.of());
    }

    private static void add(List<Finding> findings, int count, String check, String severity, String path, String role,
                            String summary, int sent) {
        if (count > 0) {
            findings.add(Finding.of(ENGINE, check, severity, "api://GET" + path, summary,
                    Map.of("principal", role, "count", count, "sent", sent)));
        }
    }

    private static Map<String, Session> sessions(URI base, ApiProbe.Plan plan, Function<String, String> env)
            throws IOException, InterruptedException {
        Map<String, Session> sessions = new LinkedHashMap<>();
        sessions.put(ANONYMOUS, new Session(AuthzProbe.client(), null));
        for (var role : plan.roles()) {
            HttpClient client = role.tokenEnv() != null ? AuthzProbe.client()
                    : AuthzProbe.login(base, plan.loginPath(), env.apply(role.usernameEnv()),
                            env.apply(role.passwordEnv()));
            String token = role.tokenEnv() == null ? null : env.apply(role.tokenEnv());
            AuthzProbe.require(client != null && (role.tokenEnv() == null || token != null),
                    role.name() + " でログインできません");
            sessions.put(role.name(), new Session(client, token));
        }
        return sessions;
    }

    private static HttpResponse<String> send(Session session, URI uri) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10));
        if (session.token() != null) {
            request.header("Authorization", "Bearer " + session.token());
        }
        return session.client().send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static Answer ask(Session session, URI base, String path) throws InterruptedException {
        AuthzProbe.require(session != null, "知らない役割があります");
        long from = System.nanoTime();
        try {
            var response = send(session, base.resolve(path));
            return new Answer(response.statusCode(),
                    response.statusCode() >= 400 && STACK.matcher(response.body()).find(),
                    Duration.ofNanos(System.nanoTime() - from).toMillis());
        } catch (IOException e) {
            return new Answer(0, false, Duration.ofNanos(System.nanoTime() - from).toMillis());
        }
    }

    private static long median(List<Long> values) {
        return values.isEmpty() ? 0 : values.stream().sorted().toList().get(values.size() / 2);
    }
}
