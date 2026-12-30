package io.quarkusdroneshop.yata.infrastructure.engine;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * API を役割ごとに参照 (GET) だけで呼び、呼べたかどうかと、応答の弱点の種類だけを返す。本文と値は残さない。
 * 攻撃の文字列は送らない。対象の外には何も送らない。
 */
public final class ApiProbe {

    /** ログインの画面を使う役割は usernameEnv と passwordEnv、トークンを使う役割は tokenEnv を指定する。 */
    public record Role(String name, String usernameEnv, String passwordEnv, String tokenEnv) {}

    public record Endpoint(String path, List<String> allow) {}

    /** 存在しない利用者名で、誤ったパスワードを決まった回数だけ送る。 */
    public record LoginLimit(String usernameEnv, Integer attempts) {}

    /** 参照 (GET) を、決まった回数だけ続けて呼ぶ。role がなければ、ログインせずに呼ぶ。 */
    public record RateLimit(String role, String path, Integer requests) {}

    /** ログアウトの後に、前の Cookie で check が開けないか。 */
    public record Logout(String role, String path, String method, String check) {}

    /** 利用者ごとのデータの認可 (BOLA)。path の {id} に、役割ごとの「自分のデータの ID」を入れて参照する。 */
    public record Bola(String path, Map<String, String> ids) {}

    public record Plan(String loginPath, List<Role> roles, List<Endpoint> apis, LoginLimit loginLimit,
                       RateLimit rateLimit, Logout logout, Bola bola) {

        public Plan(String loginPath, List<Role> roles, List<Endpoint> apis, LoginLimit loginLimit,
                    RateLimit rateLimit, Logout logout) {
            this(loginPath, roles, apis, loginLimit, rateLimit, logout, null);
        }

        public Plan(String loginPath, List<Role> roles, List<Endpoint> apis) {
            this(loginPath, roles, apis, null, null, null, null);
        }
    }

    public record Cell(String path, String role, String status) {}

    public record Issue(String path, String kind, List<String> roles) {}

    public record Result(List<Cell> cells, List<Issue> issues) {}

    private static final String ANONYMOUS = "未ログイン";
    /** 実在しないサイト。許可の応答が返るかを見るためだけに、名前を名乗る。 */
    static final String OTHER_ORIGIN = "https://yata-cors-check.invalid";
    private static final Pattern STACK = Pattern.compile(
            "(?m)^\\s*at [\\w.$]+\\([\\w.]+:\\d+\\)|Traceback \\(most recent call last\\)|SQL syntax|SQLSTATE\\[");
    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern CARD = Pattern.compile("(?<![\\w-])(?:\\d[ -]?){12,15}\\d(?![\\w-])");

    private ApiProbe() {}

    public static void validate(Plan plan) {
        AuthzProbe.require(plan.roles() != null && plan.roles().size() <= 8 && plan.apis() != null
                && plan.apis().size() <= 200, "役割は8つ、API は200までです");
        boolean form = false;
        for (Role r : plan.roles()) {
            boolean token = secret(r.tokenEnv());
            boolean password = secret(r.usernameEnv()) && secret(r.passwordEnv());
            AuthzProbe.require(r.name() != null && !r.name().isBlank() && !r.name().equals(ANONYMOUS)
                    && token != password, "役割には名前と、tokenEnv か usernameEnv と passwordEnv が必要です (YATA_SECRET_ で始まる名前)");
            form |= password;
        }
        AuthzProbe.require(!form || plan.loginPath() != null && AuthzProbe.safe(plan.loginPath()),
                "loginPath は / で始まるパスにします");
        extras(plan);
        for (Endpoint a : plan.apis()) {
            AuthzProbe.require(a.path() != null && AuthzProbe.safe(a.path()) && !a.path().contains("{")
                    && a.allow() != null, "API は / で始まるパスと allow が必要です。{id} は実際の値に置き換えます");
        }
    }

    private static void extras(Plan plan) {
        boolean login = plan.loginPath() != null && AuthzProbe.safe(plan.loginPath());
        LoginLimit l = plan.loginLimit();
        AuthzProbe.require(l == null || login && secret(l.usernameEnv())
                && (l.attempts() == null || l.attempts() >= 5 && l.attempts() <= 20),
                "loginLimit には loginPath、usernameEnv が必要です (回数は5から20)");
        RateLimit r = plan.rateLimit();
        AuthzProbe.require(r == null || r.path() != null && AuthzProbe.safe(r.path())
                && (r.requests() == null || r.requests() >= 5 && r.requests() <= 100),
                "rateLimit には path が必要です (回数は5から100)");
        Bola b = plan.bola();
        AuthzProbe.require(b == null || b.path() != null && AuthzProbe.safe(b.path().replace("{id}", "1"))
                && b.path().contains("{id}") && b.ids() != null && b.ids().size() >= 2
                && b.ids().values().stream().allMatch(v -> v != null && v.matches("[A-Za-z0-9_-]{1,100}"))
                && b.ids().keySet().stream().allMatch(n -> plan.roles().stream().anyMatch(x -> x.name().equals(n))),
                "bola には {id} を含む path と、2つ以上の役割の ids が必要です");
        Logout o = plan.logout();
        AuthzProbe.require(o == null || login && o.check() != null && AuthzProbe.safe(o.check()) && o.path() != null
                && o.path().matches("/[A-Za-z0-9._~/-]*") && !o.path().startsWith("//")
                && (o.method() == null || List.of("GET", "POST").contains(o.method()))
                && plan.roles().stream().anyMatch(x -> x.name().equals(o.role()) && x.tokenEnv() == null),
                "logout には loginPath、ログインの画面を使う role、path、check が必要です");
    }

    private static boolean secret(String name) {
        return name != null && name.matches("YATA_SECRET_[A-Z0-9_]+");
    }

    private record Session(HttpClient client, String token) {}

    public static Result run(String baseUrl, String ownerToken, Plan plan, Function<String, String> env)
            throws IOException, InterruptedException {
        validate(plan);
        URI base = URI.create(baseUrl);
        HttpClient anonymous = AuthzProbe.client();
        HttpResponse<String> owner = get(new Session(anonymous, null), base.resolve("/.well-known/yata-scan-allowed"));
        AuthzProbe.require(owner.statusCode() == 200 && owner.body().strip().equals(ownerToken), "対象の所有を確認できません");
        Map<String, Session> sessions = new LinkedHashMap<>();
        sessions.put(ANONYMOUS, new Session(anonymous, null));
        for (Role role : plan.roles()) {
            Session session = null;
            if (role.tokenEnv() != null) {
                String token = env.apply(role.tokenEnv());
                session = token == null ? null : new Session(AuthzProbe.client(), token);
            } else {
                HttpClient client = AuthzProbe.login(base, plan.loginPath(), env.apply(role.usernameEnv()),
                        env.apply(role.passwordEnv()));
                session = client == null ? null : new Session(client, null);
            }
            sessions.put(role.name(), session);
        }
        List<Cell> cells = new ArrayList<>();
        Map<List<String>, Set<String>> issues = new LinkedHashMap<>();
        for (Endpoint api : plan.apis()) {
            for (var entry : sessions.entrySet()) {
                String status = "nologin";
                if (entry.getValue() != null) {
                    HttpResponse<String> response = get(entry.getValue(), base.resolve(api.path()));
                    int code = response.statusCode();
                    status = code / 100 == 2 ? "seen" : code == 429 ? "limited" : code >= 500 ? "error" : "hidden";
                    for (String kind : weaknesses(response, !entry.getKey().equals(ANONYMOUS))) {
                        issues.computeIfAbsent(List.of(api.path(), kind), k -> new LinkedHashSet<>()).add(entry.getKey());
                    }
                }
                cells.add(new Cell(api.path(), entry.getKey(), status));
            }
        }
        return new Result(cells, issues.entrySet().stream()
                .map(e -> new Issue(e.getKey().get(0), e.getKey().get(1), List.copyOf(e.getValue()))).toList());
    }

    private static HttpResponse<String> get(Session session, URI uri) throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(15))
                .header("Origin", OTHER_ORIGIN);
        if (session.token() != null) {
            request.header("Authorization", "Bearer " + session.token());
        }
        return session.client().send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** 応答の弱点の種類。値は返さない。 */
    private static List<String> weaknesses(HttpResponse<String> response, boolean signedIn) {
        List<String> found = new ArrayList<>();
        var headers = response.headers();
        String allowed = headers.firstValue("Access-Control-Allow-Origin").orElse("");
        if (allowed.equals(OTHER_ORIGIN) || allowed.equals("null")) {
            found.add("cors");
        }
        if (response.statusCode() >= 400 && STACK.matcher(response.body()).find()) {
            found.add("error");
        }
        if (response.statusCode() / 100 == 2) {
            if (!headers.firstValue("X-Content-Type-Options").orElse("").equalsIgnoreCase("nosniff")) {
                found.add("nosniff");
            }
            String cache = headers.firstValue("Cache-Control").orElse("").toLowerCase();
            if (signedIn && !cache.contains("no-store") && !cache.contains("private")) {
                found.add("cache");
            }
            if (EMAIL.matcher(response.body()).find() || card(response.body())) {
                found.add("pii");
            }
        }
        return found;
    }

    private static boolean card(String body) {
        Matcher m = CARD.matcher(body);
        while (m.find()) {
            String digits = m.group().replaceAll("\\D", "");
            int sum = 0;
            for (int i = 0; i < digits.length(); i++) {
                int d = digits.charAt(digits.length() - 1 - i) - '0';
                sum += i % 2 == 0 ? d : d < 5 ? d * 2 : d * 2 - 9;
            }
            if (sum % 10 == 0 && digits.chars().distinct().count() > 1) {
                return true;
            }
        }
        return false;
    }
}
