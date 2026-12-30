package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.Properties;
import java.util.function.Function;

/** 止めた役割が、まだ読めるか。READABLE、DENIED、UNKNOWN を返す。行は読まない。 */
public final class Revocation {

    private static final ObjectMapper JSON = new ObjectMapper();

    private Revocation() {}

    public static String check(JsonNode config, String role, String ownerToken, Function<String, String> env)
            throws InterruptedException {
        if (config.has("postgres")) {
            return postgres(JSON.convertValue(config.get("postgres"), PostgresScan.Config.class), role, ownerToken, env);
        }
        if (config.has("iceberg")) {
            return iceberg(JSON.convertValue(config.get("iceberg"), IcebergScan.Config.class), role, env);
        }
        throw new IllegalArgumentException("止めた後の確認は、Postgres と Iceberg の対象だけで使えます");
    }

    private static String postgres(PostgresScan.Config c, String role, String ownerToken,
                                   Function<String, String> env) {
        PostgresScan.validate(c);
        var checked = c.roles().stream().filter(r -> r.name().equals(role)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("役割がありません"));
        // 所有の確認は、止めていない役割で行う
        var other = c.roles().stream().filter(r -> !r.name().equals(role)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("所有の確認に、もう1つの役割が必要です"));
        DataScan.require(env.apply(checked.userEnv()) != null && env.apply(checked.passwordEnv()) != null,
                "役割の利用者名かパスワードがありません");
        try {
            PostgresScan.tables(new PostgresScan.Config(c.host(), c.port(), c.database(), c.sslmode(),
                    java.util.List.of(other), c.tables()), ownerToken, env);
        } catch (SQLException e) {
            return "UNKNOWN";
        }
        Properties p = new Properties();
        p.put("user", env.apply(checked.userEnv()));
        p.put("password", env.apply(checked.passwordEnv()));
        p.put("sslmode", c.sslmode() == null ? "prefer" : c.sslmode());
        p.put("loginTimeout", "5");
        String url = "jdbc:postgresql://" + c.host() + ":" + c.port() + "/" + c.database();
        try (Connection connection = DriverManager.getConnection(url, p); Statement s = connection.createStatement()) {
            for (var table : c.tables()) {
                if (!table.read().contains(role)) {
                    continue;
                }
                // 表の名前は validate で安全な形に限っている
                try (ResultSet r = s.executeQuery("SELECT has_table_privilege('" + table.name() + "', 'SELECT')")) {
                    if (r.next() && r.getBoolean(1)) {
                        return "READABLE";
                    }
                } catch (SQLException e) {
                    if (!"42501".equals(e.getSQLState())) {
                        return "UNKNOWN";
                    }
                }
            }
            return "DENIED";
        } catch (SQLException e) {
            // ログインの拒否だけを「読めない」にする。届かない場合は分からない
            return e.getSQLState() != null && (e.getSQLState().startsWith("28") || e.getSQLState().equals("42501"))
                    ? "DENIED" : "UNKNOWN";
        }
    }

    private static String iceberg(IcebergScan.Config c, String role, Function<String, String> env)
            throws InterruptedException {
        IcebergScan.validate(c);
        var checked = c.roles().stream().filter(r -> r.name().equals(role)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("役割がありません"));
        var table = c.tables().stream().filter(t -> t.read().contains(role)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("この役割が読める表がありません"));
        String token = env.apply(checked.tokenEnv());
        DataScan.require(token != null, "役割のトークンがありません");
        String[] name = table.name().split("\\.");
        String url = c.baseUrl().replaceAll("/+$", "") + "/v1/"
                + (c.prefix() == null || c.prefix().isEmpty() ? "" : c.prefix() + "/")
                + "namespaces/" + name[0] + "/tables/" + name[1];
        try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(Duration.ofSeconds(5)).build()) {
            int status = client.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10))
                    .header("Authorization", "Bearer " + token).build(), HttpResponse.BodyHandlers.discarding())
                    .statusCode();
            return status == 200 ? "READABLE" : status == 401 || status == 403 ? "DENIED" : "UNKNOWN";
        } catch (IOException e) {
            return "UNKNOWN";
        }
    }
}
