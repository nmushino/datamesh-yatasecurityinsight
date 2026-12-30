package io.quarkusdroneshop.yata.infrastructure.engine;

import static io.quarkusdroneshop.yata.infrastructure.engine.DataScan.require;

import io.quarkusdroneshop.yata.model.EngineResult;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.function.Function;

/**
 * Postgres に役割ごとに接続して、認証、暗号化、権限を確かめる。
 * 読み取り専用で接続し、表の中身は読まない (SELECT は LIMIT 0)。書き込みの権限は問い合わせて調べ、書き込まない。
 */
public final class PostgresScan {

    public static final String ENGINE = "postgres-probe";
    private static final List<String> CHECKS = List.of("PG-AUTH-NONE", "PG-AUTH-BAD", "PG-TLS", "PG-AUTHZ-READ",
            "PG-AUTHZ-WRITE", "PG-AUTHZ-WIDE", "PG-PII-REACH");

    public record Role(String name, String userEnv, String passwordEnv) {}

    /** @param read 読んでよい役割。 @param write 書いてよい役割 */
    public record Table(String name, boolean pii, List<String> read, List<String> write) {}

    public record Config(String host, int port, String database, String sslmode, List<Role> roles,
                         List<Table> tables) {}

    private PostgresScan() {}

    public static void validate(Config c) {
        require(c.host() != null && c.host().matches("[A-Za-z0-9.-]{1,200}") && !c.host().startsWith("169.254.")
                && c.port() > 0 && c.port() < 65536, "Postgres の host と port が不正です");
        require(c.database() != null && c.database().matches("[A-Za-z0-9_-]{1,63}"), "Postgres の database が不正です");
        require(c.sslmode() == null || List.of("disable", "require", "verify-full").contains(c.sslmode()),
                "sslmode は disable、require、verify-full のどれかです");
        require(c.roles() != null && !c.roles().isEmpty() && c.roles().size() <= 8 && c.tables() != null
                && c.tables().size() <= 200, "Postgres の roles (1から8) と tables (200まで) が必要です");
        for (Role r : c.roles()) {
            require(r.name() != null && !r.name().isBlank() && DataScan.secret(r.userEnv())
                    && DataScan.secret(r.passwordEnv()), "Postgres の役割には name と、YATA_SECRET_ で始まる userEnv と passwordEnv が必要です");
        }
        for (Table t : c.tables()) {
            require(t.name() != null && t.name().matches("[a-z_][a-z0-9_]{0,62}\\.[a-z_][a-z0-9_]{0,62}")
                    && t.read() != null && t.write() != null, "tables には name (スキーマ.表)、read、write が必要です");
        }
    }

    public static EngineResult run(Config config, String ownerToken, Function<String, String> env, String mode) {
        DataScan scan = new DataScan(ENGINE, mode);
        String base = "postgres://" + config.host() + ":" + config.port() + "/" + config.database();
        String ssl = config.sslmode() == null ? "require" : config.sslmode();
        try {
            validate(config);
            Role first = config.roles().get(0);
            String user = env.apply(first.userEnv());
            String password = env.apply(first.passwordEnv());
            require(user != null && password != null, first.name() + " の利用者名かパスワードがありません");
            // TLS に対応しないサーバーは、暗号化なしで続けて、指摘にする (verify-full を指定した場合は続けない)
            if (ssl.equals("require") && lacksTls(config, user, password)) {
                ssl = "disable";
            }
            // 所有の確認。データベースの説明 (COMMENT) に、所有確認の値を置く
            try (Connection c = connect(config, ssl, user, password); Statement s = c.createStatement();
                 ResultSet r = s.executeQuery("SELECT shobj_description(oid, 'pg_database') FROM pg_database "
                         + "WHERE datname = current_database()")) {
                require(r.next() && String.valueOf(r.getString(1)).contains(ownerToken), "対象の所有を確認できません");
            }
            if (connects(config, ssl, user, null)) {
                scan.add("PG-AUTH-NONE", "HIGH", base, "パスワードなしで Postgres に接続できる", Map.of());
            }
            if (connects(config, ssl, user, password + "-yata-wrong")) {
                scan.add("PG-AUTH-BAD", "HIGH", base, "誤ったパスワードで Postgres に接続できる", Map.of());
            }
            if (ssl.equals("disable") || connects(config, "disable", user, password)) {
                scan.add("PG-TLS", "HIGH", base, "暗号化していない Postgres の接続を受け付ける", Map.of());
            }
            for (Role role : config.roles()) {
                String u = env.apply(role.userEnv());
                String p = env.apply(role.passwordEnv());
                if (u == null || p == null) {
                    scan.unverified.add(role.name() + " の利用者名かパスワードがありません");
                    continue;
                }
                try (Connection c = connect(config, ssl, u, p)) {
                    role(scan, c, config, role, base);
                } catch (SQLException e) {
                    scan.unverified.add(role.name() + " で確かめられません (" + e.getSQLState() + ")");
                }
            }
            return scan.result(CHECKS, config.tables().stream().map(t -> base + "/" + t.name()).toList());
        } catch (SQLException e) {
            return scan.failed(CHECKS, "Postgres の試験を実行できません (" + e.getSQLState() + ")");
        } catch (IllegalArgumentException e) {
            return scan.failed(CHECKS, "Postgres の試験を実行できません: " + e.getMessage());
        }
    }

    private static void role(DataScan scan, Connection c, Config config, Role role, String base) throws SQLException {
        Map<String, Object> who = Map.of("principal", role.name());
        try (Statement s = c.createStatement()) {
            try (ResultSet r = s.executeQuery(
                    "SELECT rolsuper OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname = current_user")) {
                if (r.next() && r.getBoolean(1)) {
                    scan.add("PG-AUTHZ-WIDE", "HIGH", base, "Postgres の利用者に管理者の権限がある", who);
                }
            }
            for (Table t : config.tables()) {
                String location = base + "/" + t.name();
                if (!t.read().contains(role.name()) && readable(s, t.name())) {
                    scan.add(t.pii() ? "PG-PII-REACH" : "PG-AUTHZ-READ", "HIGH", location,
                            t.pii() ? "個人情報のある表を、許可外の利用者が読める" : "許可のない利用者が表を読める", who);
                }
                if (!t.write().contains(role.name())) {
                    // 表の名前は validate で英小文字、数字、_ だけに限っている
                    try (ResultSet r = s.executeQuery("SELECT has_table_privilege('" + t.name()
                            + "', 'INSERT, UPDATE, DELETE, TRUNCATE')")) {
                        if (r.next() && r.getBoolean(1)) {
                            scan.add("PG-AUTHZ-WRITE", "HIGH", location, "許可のない利用者が表を書き換えられる", who);
                        }
                    } catch (SQLException e) {
                        if (!"42501".equals(e.getSQLState())) {
                            throw e;
                        }
                    }
                }
            }
        }
    }

    private static boolean readable(Statement s, String table) throws SQLException {
        try (ResultSet ignored = s.executeQuery("SELECT * FROM " + table + " LIMIT 0")) {
            return true;
        } catch (SQLException e) {
            if ("42501".equals(e.getSQLState())) {
                return false;
            }
            throw e;
        }
    }

    private static boolean lacksTls(Config config, String user, String password) {
        try (Connection ignored = connect(config, "require", user, password)) {
            return false;
        } catch (SQLException e) {
            return String.valueOf(e.getMessage()).contains("SSL") && connects(config, "disable", user, password);
        }
    }

    private static boolean connects(Config config, String ssl, String user, String password) {
        try (Connection ignored = connect(config, ssl, user, password)) {
            return true;
        } catch (SQLException e) {
            return false;
        }
    }

    private static Connection connect(Config config, String ssl, String user, String password) throws SQLException {
        Properties p = new Properties();
        p.setProperty("user", user);
        if (password != null) {
            p.setProperty("password", password);
        }
        p.setProperty("sslmode", ssl);
        p.setProperty("connectTimeout", "5");
        p.setProperty("socketTimeout", "15");
        p.setProperty("readOnly", "true");
        p.setProperty("ApplicationName", "yata-scan");
        Connection c = new org.postgresql.Driver()
                .connect("jdbc:postgresql://" + config.host() + ":" + config.port() + "/" + config.database(), p);
        if (c == null) {
            throw new SQLException("接続できません", "08001");
        }
        return c;
    }
}
