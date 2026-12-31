package io.quarkusdroneshop.yata.infrastructure.engine;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * 検知の試験で、監視が気づくはずの動きを起こす。回数には上限があり、攻撃のコードは送らない。
 * 所有を確認できた対象にだけ使う。応答の本文は残さない。
 */
public final class DetectionProbe {

    private static final int OPENS = 100;
    private static final int FAILURES = 10;
    private static final String NOBODY = "yata-detection-test";

    private DetectionProbe() {}

    /** 短時間に多くの URL を開く。登録した画面を、ログインせずに参照 (GET) だけで繰り返し開く。 */
    public static String manyPages(String baseUrl, String token, List<String> paths)
            throws IOException, InterruptedException {
        URI base = owned(baseUrl, token);
        List<String> safe = paths.stream().filter(AuthzProbe::safe).filter(p -> !p.contains("{")).distinct().toList();
        AuthzProbe.require(!safe.isEmpty(), "開く画面がありません");
        HttpClient client = AuthzProbe.client();
        for (int i = 0; i < OPENS; i++) {
            open(client, base.resolve(safe.get(i % safe.size())));
        }
        return "画面を " + OPENS + " 回開きました";
    }

    /** 権限のない画面を次々に試す。期待する権限で許していない役割として開く。 */
    public static String forbiddenPages(String baseUrl, String token, AuthzProbe.Plan plan,
            Function<String, String> env) throws IOException, InterruptedException {
        AuthzProbe.validate(plan);
        URI base = owned(baseUrl, token);
        List<String> roles = new ArrayList<>();
        roles.add(null);
        plan.roles().forEach(r -> roles.add(r.name()));
        int tried = 0;
        for (String name : roles) {
            List<AuthzProbe.Page> denied = plan.pages().stream()
                    .filter(p -> name == null || !p.allow().contains(name)).toList();
            if (denied.isEmpty()) {
                continue;
            }
            HttpClient client = AuthzProbe.client();
            if (name != null) {
                var role = plan.roles().stream().filter(r -> r.name().equals(name)).findFirst().orElseThrow();
                client = AuthzProbe.login(base, plan.loginPath(), env.apply(role.usernameEnv()),
                        env.apply(role.passwordEnv()));
                AuthzProbe.require(client != null, name + " でログインできません");
            }
            for (var page : denied) {
                open(client, base.resolve(page.path()));
                tried++;
            }
        }
        AuthzProbe.require(tried > 0, "権限のない画面がありません");
        return "権限のない画面を " + tried + " 回開きました";
    }

    /** ログインの失敗を繰り返す。利用者名の指定がなければ、実在しない名前を使い、アカウントをロックしない。 */
    public static String loginFailures(String baseUrl, String token, String loginPath, String user)
            throws IOException, InterruptedException {
        AuthzProbe.require(AuthzProbe.safe(loginPath), "loginPath は / で始まるパスにします");
        URI base = owned(baseUrl, token);
        String name = user == null || user.isBlank() ? NOBODY : user;
        int sent = 0;
        for (; sent < FAILURES; sent++) {
            int status = AuthzProbe.submit(AuthzProbe.client(), base, loginPath, name, "yata-wrong-" + sent);
            AuthzProbe.require(status != -1, "ログインのフォームがありません");
            if (status == 429 || status == 423) {
                return "ログインを " + (sent + 1) + " 回失敗させたところで、制限されました";
            }
        }
        return "ログインを " + sent + " 回失敗させました";
    }

    private static URI owned(String baseUrl, String token) throws IOException, InterruptedException {
        URI base = URI.create(baseUrl);
        var response = AuthzProbe.client().send(HttpRequest.newBuilder(base.resolve("/.well-known/yata-scan-allowed"))
                .timeout(Duration.ofSeconds(15)).build(), HttpResponse.BodyHandlers.ofString());
        AuthzProbe.require(response.statusCode() == 200 && response.body().strip().equals(token),
                "対象の所有を確認できません");
        return base;
    }

    private static void open(HttpClient client, URI url) throws IOException, InterruptedException {
        client.send(HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(15)).build(),
                HttpResponse.BodyHandlers.discarding());
    }
}
