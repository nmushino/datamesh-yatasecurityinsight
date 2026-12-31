package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * OpenAPI (JSON) の参照 (GET) の操作を、境界の値や型の違う値で呼ぶ。攻撃の文字列は送らない。
 * 応答の本文と値は残さない。
 */
public final class SpecScan {

    public static final String ENGINE = "api-spec";
    private static final String AUTH = "API-SPEC-AUTH";
    private static final String ERROR = "API-SPEC-ERROR";
    private static final String LEAK = "API-SPEC-LEAK";
    private static final int MAX_REQUESTS = 300;
    private static final List<String> UNUSUAL =
            List.of("", "abc", "-1", "0", "99999999999999999999", "null", "あ", "a".repeat(2000));
    private static final Pattern STACK = Pattern.compile(
            "(?m)^\\s*at [\\w.$]+\\([\\w.]+:\\d+\\)|Traceback \\(most recent call last\\)|SQL syntax|SQLSTATE\\[");
    private static final Pattern PATH = Pattern.compile("/(?!/)[A-Za-z0-9._~{}/-]*");

    private SpecScan() {}

    /** 試験する操作。parameters は、値を変える入力の名前と、場所 (path か query)。 */
    record Operation(String path, boolean secured, Map<String, String> parameters) {}

    static List<Operation> operations(JsonNode spec) {
        String base = spec.path("servers").path(0).path("url").asText(spec.path("basePath").asText(""));
        if (base.contains("://")) {
            base = URI.create(base).getPath();
        }
        String prefix = base.endsWith("/") ? base.substring(0, base.length() - 1) : base;
        boolean everywhere = spec.path("security").size() > 0;
        List<Operation> found = new ArrayList<>();
        spec.path("paths").fields().forEachRemaining(p -> {
            JsonNode get = p.getValue().get("get");
            String path = prefix + p.getKey();
            if (get == null || !PATH.matcher(path).matches()) {
                return;
            }
            var parameters = new java.util.LinkedHashMap<String, String>();
            for (JsonNode list : List.of(p.getValue().path("parameters"), get.path("parameters"))) {
                for (JsonNode x : list) {
                    String in = x.path("in").asText();
                    if (in.equals("path") || in.equals("query")) {
                        parameters.put(x.path("name").asText(), in);
                    }
                }
            }
            found.add(new Operation(path, get.has("security") ? get.path("security").size() > 0 : everywhere,
                    parameters));
        });
        return found;
    }

    /**
     * @param plan 「API の試験」に保存した役割。最初の役割でログインして、入力の確認を行う。なければ、ログインしない
     */
    public static EngineResult run(String baseUrl, String ownerToken, JsonNode spec, ApiProbe.Plan plan,
                                   Function<String, String> env, String mode) throws InterruptedException {
        String started = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        try {
            URI base = URI.create(baseUrl);
            HttpClient anonymous = AuthzProbe.client();
            var owner = get(anonymous, null, base.resolve("/.well-known/yata-scan-allowed"));
            if (owner.statusCode() != 200 || !owner.body().strip().equals(ownerToken)) {
                return failed(started, mode, "対象の所有を確認できません");
            }
            HttpClient signedIn = anonymous;
            String token = null;
            if (plan != null && plan.roles() != null && !plan.roles().isEmpty()) {
                ApiProbe.Role role = plan.roles().get(0);
                if (role.tokenEnv() != null) {
                    token = env.apply(role.tokenEnv());
                } else {
                    signedIn = AuthzProbe.login(base, plan.loginPath(), env.apply(role.usernameEnv()),
                            env.apply(role.passwordEnv()));
                }
                if (signedIn == null || role.tokenEnv() != null && token == null) {
                    return failed(started, mode, "「API の試験」の最初の役割で、ログインできません");
                }
            }
            List<Operation> operations = operations(spec);
            if (operations.isEmpty()) {
                return failed(started, mode, "仕様に、呼べる参照 (GET) の操作がありません");
            }
            List<Finding> findings = new ArrayList<>();
            List<String> scope = new ArrayList<>();
            int sent = 0;
            for (Operation o : operations) {
                if (sent >= MAX_REQUESTS) {
                    break;
                }
                String location = "api://" + o.path();
                scope.add(location);
                if (o.secured()) {
                    sent++;
                    if (get(anonymous, null, base.resolve(url(o, null, null))).statusCode() / 100 == 2) {
                        add(findings, AUTH, "HIGH", location, "仕様で認証が必要な API を、ログインなしで呼べる");
                    }
                }
                for (String name : o.parameters().keySet()) {
                    for (String value : UNUSUAL) {
                        // 空の値はパスに入れると別の API になる
                        if (sent >= MAX_REQUESTS || value.isEmpty() && o.parameters().get(name).equals("path")) {
                            continue;
                        }
                        sent++;
                        var response = get(signedIn, token, base.resolve(url(o, name, value)));
                        if (response.statusCode() >= 500) {
                            add(findings, ERROR, "MEDIUM", location, "想定外の入力で、API がサーバーのエラーになる");
                        }
                        if (STACK.matcher(response.body()).find()) {
                            add(findings, LEAK, "MEDIUM", location, "想定外の入力への応答に、内部の情報が出る");
                        }
                    }
                }
            }
            String rest = sent >= MAX_REQUESTS ? "要求の上限 (" + MAX_REQUESTS + " 回) で打ち切りました" : null;
            List<CheckResult> checks = new ArrayList<>();
            for (String id : List.of(AUTH, ERROR, LEAK)) {
                long count = findings.stream().filter(f -> f.checkId().equals(id)).count();
                checks.add(count > 0 ? new CheckResult(id, Status.FAILED, count + " 件")
                        : new CheckResult(id, rest == null ? Status.PASSED : Status.ERROR, rest));
            }
            return new EngineResult(ENGINE, "1", null, mode, started, checks, findings, scope, List.of());
        } catch (IOException | IllegalArgumentException e) {
            return failed(started, mode, "API の仕様からの試験を実行できません: " + e.getClass().getSimpleName());
        }
    }

    /** name の入力だけを value にした URL。ほかの path の入力は 1 にする。 */
    static String url(Operation o, String name, String value) {
        String path = o.path();
        StringBuilder query = new StringBuilder();
        for (var p : o.parameters().entrySet()) {
            boolean target = p.getKey().equals(name);
            if (p.getValue().equals("path")) {
                path = path.replace("{" + p.getKey() + "}", target ? encode(value) : "1");
            } else if (target) {
                query.append('?').append(encode(name)).append('=').append(encode(value));
            }
        }
        return path.replaceAll("\\{[^}]*}", "1") + query;
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static HttpResponse<String> get(HttpClient client, String token, URI uri)
            throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(15));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static void add(List<Finding> findings, String check, String severity, String location, String summary) {
        Finding finding = Finding.of(ENGINE, check, severity, location, summary, Map.of());
        if (findings.stream().noneMatch(f -> f.fingerprint().equals(finding.fingerprint()))) {
            findings.add(finding);
        }
    }

    private static EngineResult failed(String started, String mode, String reason) {
        return new EngineResult(ENGINE, "1", null, mode, started,
                List.of(AUTH, ERROR, LEAK).stream().map(id -> new CheckResult(id, Status.ERROR, reason)).toList(),
                List.of(), List.of(), List.of());
    }
}
