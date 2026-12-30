package io.quarkusdroneshop.yata.infrastructure.engine;

import java.io.IOException;
import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * 役割ごとにログインして、画面を参照 (GET) だけで開き、見えたかどうかだけを返す。本文と値は残さない。
 * ログインはフォームに利用者名とパスワードを送る形だけに対応する。対象の外には何も送らない。
 */
public final class AuthzProbe {

    public record Role(String name, String usernameEnv, String passwordEnv) {}

    public record Page(String path, List<String> allow) {}

    public record Plan(String loginPath, List<Role> roles, List<Page> pages) {}

    public record Cell(String path, String role, String status) {}

    private static final Pattern FORM = Pattern.compile("(?is)<form[^>]*\\saction=\"([^\"]*)\"[^>]*>(.*?)</form>");
    private static final Pattern HIDDEN = Pattern.compile("(?i)<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\"");

    private AuthzProbe() {}

    public static void validate(Plan plan) {
        require(plan.loginPath() != null && safe(plan.loginPath()), "loginPath は / で始まるパスにします");
        require(plan.roles() != null && plan.roles().size() <= 8 && plan.pages() != null && plan.pages().size() <= 100,
                "役割は8つ、画面は100までです");
        for (Role r : plan.roles()) {
            require(r.name() != null && !r.name().isBlank() && r.usernameEnv() != null && r.passwordEnv() != null
                    && r.usernameEnv().matches("YATA_SECRET_[A-Z0-9_]+") && r.passwordEnv().matches("YATA_SECRET_[A-Z0-9_]+"),
                    "役割には名前と、YATA_SECRET_ で始まる環境変数の名前が必要です");
        }
        for (Page p : plan.pages()) {
            require(p.path() != null && safe(p.path()) && p.allow() != null, "画面は / で始まるパスと allow が必要です");
        }
    }

    /** ログアウトや、別のサイトへ向くパスは受け付けない。 */
    static boolean safe(String path) {
        return path.matches("/[A-Za-z0-9._~/?=&%{}-]*") && !path.startsWith("//") && !path.matches("(?i).*log-?out.*");
    }

    static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException(message);
        }
    }

    public static List<Cell> run(String baseUrl, String token, Plan plan, Function<String, String> env)
            throws IOException, InterruptedException {
        validate(plan);
        URI base = URI.create(baseUrl);
        HttpClient anonymous = client();
        HttpResponse<String> owner = get(anonymous, base.resolve("/.well-known/yata-scan-allowed"));
        require(owner.statusCode() == 200 && owner.body().strip().equals(token), "対象の所有を確認できません");
        Map<String, HttpClient> clients = new LinkedHashMap<>();
        clients.put("未ログイン", anonymous);
        for (Role role : plan.roles()) {
            clients.put(role.name(), login(base, plan.loginPath(), env.apply(role.usernameEnv()),
                    env.apply(role.passwordEnv())));
        }
        List<Cell> cells = new ArrayList<>();
        for (Page page : plan.pages()) {
            for (var entry : clients.entrySet()) {
                String status = "error";
                if (entry.getValue() != null) {
                    int code = get(entry.getValue(), base.resolve(page.path())).statusCode();
                    status = code == 200 ? "seen" : code >= 500 ? "error" : "hidden";
                }
                cells.add(new Cell(page.path(), entry.getKey(), status));
            }
        }
        return cells;
    }

    static HttpClient client() {
        return HttpClient.newBuilder().cookieHandler(new CookieManager()).followRedirects(HttpClient.Redirect.NEVER)
                .proxy(HttpClient.Builder.NO_PROXY).connectTimeout(Duration.ofSeconds(5)).build();
    }

    private static HttpResponse<String> get(HttpClient client, URI uri) throws IOException, InterruptedException {
        return client.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(15)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    /** ログインできなければ null。 */
    static HttpClient login(URI base, String path, String user, String password)
            throws IOException, InterruptedException {
        if (user == null || password == null) {
            return null;
        }
        HttpClient client = client();
        int code = submit(client, base, path, user, password);
        return code / 100 == 2 || code / 100 == 3 ? client : null;
    }

    /** ログインのフォームを送り、応答の状態を返す。フォームがなければ -1。 */
    static int submit(HttpClient client, URI base, String path, String user, String password)
            throws IOException, InterruptedException {        URI page = base.resolve(path);
        Matcher form = FORM.matcher(get(client, page).body());
        if (!form.find()) {
            return -1;
        }
        URI action = page.resolve(form.group(1));
        if (!base.getAuthority().equals(action.getAuthority())) {
            return -1;
        }
        Map<String, String> fields = new LinkedHashMap<>();
        Matcher hidden = HIDDEN.matcher(form.group(2));
        while (hidden.find()) {
            fields.put(hidden.group(1), hidden.group(2));
        }
        fields.put("username", user);
        fields.put("password", password);
        String body = fields.entrySet().stream().map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
        return client.send(HttpRequest.newBuilder(action).timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.discarding())
                .statusCode();
    }
}
