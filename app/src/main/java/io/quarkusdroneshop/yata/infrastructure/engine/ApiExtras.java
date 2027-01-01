package io.quarkusdroneshop.yata.infrastructure.engine;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.net.CookieManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.net.ssl.SSLException;

/**
 * 防御が効くかの確認。決まった回数の操作が拒否されること、ログアウトでセッションが無効になること、TLS を見る。
 * 所有を確認できた対象にだけ使う。
 */
final class ApiExtras {

    final List<Finding> findings = new ArrayList<>();
    final List<CheckResult> checks = new ArrayList<>();

    private void add(String check, String severity, String location, String summary) {
        findings.add(Finding.of(ApiScan.ENGINE, check, severity, location, summary, Map.of()));
        checks.add(new CheckResult(check, Status.FAILED, summary));
    }

    private void pass(String check) {
        checks.add(new CheckResult(check, Status.PASSED, null));
    }

    private void error(String check, String reason) {
        checks.add(new CheckResult(check, Status.ERROR, reason));
    }

    /** 手元 (ループバック) の HTTP は、練習用なので調べない。古いバージョンの TLS を受け付けるかは調べない。 */
    void tls(URI base) throws InterruptedException {
        String location = "api://" + base.getAuthority();
        if (!"https".equals(base.getScheme())) {
            if (!List.of("localhost", "127.0.0.1", "[::1]").contains(base.getHost())) {
                add("API-TLS", "HIGH", location, "暗号化していない接続 (HTTP) を使っている");
            }
            return;
        }
        try (HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()) {
            var response = client.send(HttpRequest.newBuilder(base).timeout(Duration.ofSeconds(15)).build(),
                    HttpResponse.BodyHandlers.discarding());
            var certificate = (X509Certificate) response.sslSession().orElseThrow().getPeerCertificates()[0];
            if (certificate.getNotAfter().toInstant().isBefore(Instant.now().plus(Duration.ofDays(14)))) {
                add("API-TLS", "MEDIUM", location, "証明書の期限が14日以内に切れる");
            } else {
                pass("API-TLS");
            }
        } catch (SSLException e) {
            add("API-TLS", "HIGH", location, "証明書を確かめられない (期限切れ、名前の違い、知らない発行元)");
        } catch (IOException e) {
            error("API-TLS", "接続できません: " + e.getClass().getSimpleName());
        }
    }

    void run(URI base, ApiProbe.Plan plan, Function<String, String> env) throws InterruptedException {
        if (plan.loginLimit() != null) {
            try {
                loginLimit(base, plan, env);
            } catch (IOException e) {
                error("API-LOGIN-LIMIT", "確認できません: " + e.getClass().getSimpleName());
            }
        }
        if (plan.rateLimit() != null) {
            try {
                rateLimit(base, plan, env);
            } catch (IOException e) {
                error("API-RATE-LIMIT", "確認できません: " + e.getClass().getSimpleName());
            }
        }
        if (plan.bola() != null) {
            try {
                bola(base, plan, env);
            } catch (IOException e) {
                error("API-BOLA", "確認できません: " + e.getClass().getSimpleName());
            }
        }
        if (plan.logout() != null) {
            try {
                logout(base, plan, env);
            } catch (IOException e) {
                error("API-LOGOUT", "確認できません: " + e.getClass().getSimpleName());
            }
        }
    }

    /** 自分のデータは読め、相手のデータは読めないこと。参照 (GET) だけで、本文は残さない。 */
    private void bola(URI base, ApiProbe.Plan plan, Function<String, String> env)
            throws IOException, InterruptedException {
        var bola = plan.bola();
        String location = "api://GET" + bola.path();
        boolean leaked = false;
        for (var reader : bola.ids().keySet()) {
            var role = plan.roles().stream().filter(r -> r.name().equals(reader)).findFirst().orElseThrow();
            HttpClient client = AuthzProbe.client();
            String token = null;
            if (role.tokenEnv() != null) {
                token = env.apply(role.tokenEnv());
            } else {
                client = AuthzProbe.login(base, plan.loginPath(), env.apply(role.usernameEnv()),
                        env.apply(role.passwordEnv()));
            }
            if (client == null || role.tokenEnv() != null && token == null) {
                error("API-BOLA", reader + " でログインできません");
                return;
            }
            // 対照確認: 自分のデータが読めなければ、拒否の結果は意味を持たない
            if (read(client, token, base, bola.path(), bola.ids().get(reader)) / 100 != 2) {
                error("API-BOLA", reader + " が自分のデータを読めません");
                return;
            }
            for (var other : bola.ids().entrySet()) {
                if (other.getKey().equals(reader) || other.getValue().equals(bola.ids().get(reader))) {
                    continue;
                }
                int status = read(client, token, base, bola.path(), other.getValue());
                if (status / 100 == 2) {
                    leaked = true;
                } else if (status != 401 && status != 403 && status != 404) {
                    error("API-BOLA", "判定できません (状態 " + status + ")");
                    return;
                }
            }
        }
        if (leaked) {
            add("API-BOLA", "HIGH", location, "ほかの利用者のデータを、ID を指定して読める");
        } else {
            pass("API-BOLA");
        }
    }

    private static int read(HttpClient client, String token, URI base, String path, String id)
            throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(base.resolve(path.replace("{id}", id))).timeout(Duration.ofSeconds(15));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    private void loginLimit(URI base, ApiProbe.Plan plan, Function<String, String> env)
            throws IOException, InterruptedException {
        String user = env.apply(plan.loginLimit().usernameEnv());
        if (user == null) {
            error("API-LOGIN-LIMIT", "利用者名の環境変数がありません");
            return;
        }
        int attempts = plan.loginLimit().attempts() == null ? 10 : plan.loginLimit().attempts();
        for (int i = 0; i < attempts; i++) {
            int status = AuthzProbe.submit(AuthzProbe.client(), base, plan.loginPath(), user, "yata-wrong-" + i);
            if (status == 429 || status == 423 || status == 403) {
                pass("API-LOGIN-LIMIT");
                return;
            }
            if (status != 200 && status != 401 && status / 100 != 3) {
                error("API-LOGIN-LIMIT", "ログインを試せません (状態 " + status + ")");
                return;
            }
        }
        add("API-LOGIN-LIMIT", "MEDIUM", "api://POST" + plan.loginPath(), "ログインの失敗を繰り返しても制限されない");
    }

    private void rateLimit(URI base, ApiProbe.Plan plan, Function<String, String> env)
            throws IOException, InterruptedException {
        var limit = plan.rateLimit();
        HttpClient client = AuthzProbe.client();
        String token = null;
        if (limit.role() != null) {
            var role = plan.roles().stream().filter(r -> r.name().equals(limit.role())).findFirst().orElse(null);
            if (role != null && role.tokenEnv() != null) {
                token = env.apply(role.tokenEnv());
            } else if (role != null) {
                client = AuthzProbe.login(base, plan.loginPath(), env.apply(role.usernameEnv()),
                        env.apply(role.passwordEnv()));
            }
            if (role == null || client == null || role.tokenEnv() != null && token == null) {
                error("API-RATE-LIMIT", "役割でログインできません");
                return;
            }
        }
        var request = HttpRequest.newBuilder(base.resolve(limit.path())).timeout(Duration.ofSeconds(15));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        int requests = limit.requests() == null ? 30 : limit.requests();
        for (int i = 0; i < requests; i++) {
            int status = client.send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
            if (status == 429) {
                pass("API-RATE-LIMIT");
                return;
            }
            if (status / 100 != 2) {
                error("API-RATE-LIMIT", "呼び出せません (状態 " + status + ")");
                return;
            }
        }
        add("API-RATE-LIMIT", "LOW", "api://GET" + limit.path(), "続けて " + requests + " 回呼んでも制限されない");
    }

    private void logout(URI base, ApiProbe.Plan plan, Function<String, String> env)
            throws IOException, InterruptedException {
        var out = plan.logout();
        var role = plan.roles().stream().filter(r -> r.name().equals(out.role())).findFirst().orElseThrow();
        var check = HttpRequest.newBuilder(base.resolve(out.check())).timeout(Duration.ofSeconds(15));
        if (AuthzProbe.client().send(check.build(), HttpResponse.BodyHandlers.discarding()).statusCode() / 100 == 2) {
            error("API-LOGOUT", "確認に使うパスが、ログインなしで開けます");
            return;
        }
        HttpClient client = AuthzProbe.login(base, plan.loginPath(), env.apply(role.usernameEnv()),
                env.apply(role.passwordEnv()));
        if (client == null
                || client.send(check.build(), HttpResponse.BodyHandlers.discarding()).statusCode() / 100 != 2) {
            error("API-LOGOUT", "ログインして確認のパスを開けません");
            return;
        }
        String cookies = ((CookieManager) client.cookieHandler().orElseThrow()).getCookieStore().getCookies().stream()
                .map(c -> c.getName() + "=" + c.getValue()).collect(Collectors.joining("; "));
        var leave = HttpRequest.newBuilder(base.resolve(out.path())).timeout(Duration.ofSeconds(15));
        if ("POST".equals(out.method())) {
            leave.POST(HttpRequest.BodyPublishers.noBody());
        }
        int left = client.send(leave.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
        if (left >= 400) {
            error("API-LOGOUT", "ログアウトできません (状態 " + left + ")");
            return;
        }
        // Cookie を消すだけでなく、サーバー側で無効になったかを、前の Cookie を送って確かめる
        int after = AuthzProbe.client().send(check.header("Cookie", cookies).build(),
                HttpResponse.BodyHandlers.discarding()).statusCode();
        if (after / 100 == 2) {
            add("API-LOGOUT", "HIGH", "api://GET" + out.check(), "ログアウトした後も、前のセッションが使える");
        } else {
            pass("API-LOGOUT");
        }
    }
}
