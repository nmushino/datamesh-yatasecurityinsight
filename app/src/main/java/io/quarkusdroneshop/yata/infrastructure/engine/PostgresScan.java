package io.quarkusdroneshop.yata.infrastructure.engine;

import static io.quarkusdroneshop.yata.infrastructure.engine.DataScan.require;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Reach;
import io.quarkusdroneshop.yata.model.Status;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.regex.Pattern;
import java.util.Comparator;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.stream.Collectors;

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
    /**
     * @param columns    列ごとの読んでよい役割 (個人情報の列など)。指定した列だけ確かめる
     * @param rowLimited 行の制限 (row level security) が効いていないといけない役割
     */
    public record Table(String name, boolean pii, List<String> read, List<String> write,
                        Map<String, List<String>> columns, List<String> rowLimited) {

        public Table(String name, boolean pii, List<String> read, List<String> write) {
            this(name, pii, read, write, null, null);
        }
    }

    /**
     * @param undecided 確定した権限の表を使う場合だけ指定する。null でなければ、表にない表も未定にする
     * @param basis     期待値の出どころ (権限の表のバージョン)。結果に残す
     */
    public record Config(String host, int port, String database, String sslmode, List<Role> roles,
                         List<Table> tables, List<String> undecided, String basis, List<Table> patterns) {

        public Config(String host, int port, String database, String sslmode, List<Role> roles, List<Table> tables) {
            this(host, port, database, sslmode, roles, tables, null, null, null);
        }
    }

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
            require(t.columns() == null || t.columns().size() <= 50 && t.columns().entrySet().stream()
                    .allMatch(e -> e.getKey().matches("[a-z_][a-z0-9_]{0,62}") && e.getValue() != null),
                    "columns は「列の名前: 読んでよい役割の一覧」です");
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
            try (Connection c = connect(config, ssl, user, password)) {
                require(owned(c, ownerToken), "対象の所有を確認できません");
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
            // 未定の表: 権限の表で未定にした表と、バージョンにない表
            Set<String> open = new TreeSet<>();
            Set<String> existing = new TreeSet<>();
            if (config.undecided() != null) {
                Set<String> listed = config.tables().stream().map(Table::name).collect(Collectors.toSet());
                try (Connection c = connect(config, ssl, user, password)) {
                    existing.addAll(tables(c));
                }
                open.addAll(config.undecided());
                if (config.patterns() != null) {
                    Set<String> fixed = new TreeSet<>(listed);
                    fixed.addAll(open);
                    List<Table> added = expand(config.patterns(), existing, fixed);
                    if (!added.isEmpty()) {
                        List<Table> tables = new ArrayList<>(config.tables());
                        tables.addAll(added);
                        String basis = config.basis() + " (名前の型で当てはめた表: "
                                + added.stream().map(Table::name).collect(Collectors.joining(", ")) + ")";
                        config = new Config(config.host(), config.port(), config.database(), config.sslmode(),
                                config.roles(), tables, config.undecided(), basis, config.patterns());
                        added.forEach(t -> listed.add(t.name()));
                    }
                }
                existing.stream().filter(t -> !listed.contains(t)).forEach(open::add);
            }
            List<Reach> reach = new ArrayList<>();
            for (Role role : config.roles()) {
                String u = env.apply(role.userEnv());
                String p = env.apply(role.passwordEnv());
                List<Reach> cells = new ArrayList<>();
                if (u == null || p == null) {
                    scan.unverified.add(role.name() + " の利用者名かパスワードがありません");
                } else {
                    try (Connection c = connect(config, ssl, u, p)) {
                        role(scan, c, config, role, base, cells);
                        undecided(c, open, existing, role, cells);
                    } catch (SQLException e) {
                        scan.unverified.add(role.name() + " で確かめられません (" + e.getSQLState() + ")");
                    }
                }
                // 試せなかった表も、一覧に残す
                for (Table t : config.tables()) {
                    if (cells.stream().noneMatch(x -> x.resource().equals(t.name()))) {
                        cells.add(new Reach(t.name(), t.pii(), role.name(), t.read().contains(role.name()),
                                t.write().contains(role.name()), null, null));
                    }
                }
                reach.addAll(cells);
            }
            List<String> ids = new ArrayList<>(CHECKS);
            if (config.tables().stream().anyMatch(t -> t.columns() != null)) {
                ids.add("PG-AUTHZ-COLUMN");
            }
            if (config.tables().stream().anyMatch(t -> t.rowLimited() != null)) {
                ids.add("PG-AUTHZ-ROW");
            }
            EngineResult r = scan.result(ids, config.tables().stream().map(t -> base + "/" + t.name()).toList());
            if (!open.isEmpty()) {
                r = withUndecided(r, open);
            }
            return new EngineResult(r.engine(), r.engineVersion(), r.feedDate(), r.mode(), r.startedAt(), r.checks(),
                    r.findings(), r.scope(), config.basis() == null ? List.of() : List.of(config.basis()), null, reach);
        } catch (SQLException e) {
            return scan.failed(CHECKS, "Postgres の試験を実行できません (" + e.getSQLState() + ")");
        } catch (IllegalArgumentException e) {
            return scan.failed(CHECKS, "Postgres の試験を実行できません: " + e.getMessage());
        }
    }

    /** 権限が未定の表があるときは、表の権限の確認を合格にしない。 */
    private static EngineResult withUndecided(EngineResult r, Set<String> open) {
        String reason = "権限が未定の表があります: " + String.join(", ", open.stream().limit(10).toList())
                + (open.size() > 10 ? " ほか " + (open.size() - 10) : "");
        var checks = r.checks().stream().map(c -> c.status() == Status.PASSED
                && List.of("PG-AUTHZ-READ", "PG-AUTHZ-WRITE", "PG-PII-REACH").contains(c.id())
                        ? new CheckResult(c.id(), Status.ERROR, reason) : c).toList();
        return new EngineResult(r.engine(), r.engineVersion(), r.feedDate(), r.mode(), r.startedAt(), checks,
                r.findings(), r.scope(), r.subjects());
    }

    /** 表の名前の一覧。権限は読まない。 */
    public static List<String> tables(Config config, String ownerToken, Function<String, String> env)
            throws SQLException {
        validate(config);
        Role first = config.roles().get(0);
        String user = env.apply(first.userEnv());
        String password = env.apply(first.passwordEnv());
        require(user != null && password != null, first.name() + " の利用者名かパスワードがありません");
        String ssl = config.sslmode() == null ? "require" : config.sslmode();
        if (ssl.equals("require") && lacksTls(config, user, password)) {
            ssl = "disable";
        }
        try (Connection c = connect(config, ssl, user, password)) {
            require(owned(c, ownerToken), "対象の所有を確認できません");
            return tables(c);
        }
    }

    private static List<String> tables(Connection c) throws SQLException {
        List<String> names = new ArrayList<>();
        // pg_catalog から読むので、権限のない表の名前も出る
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                "SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                        + "WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND n.nspname NOT LIKE 'pg\\_%' "
                        + "AND n.nspname <> 'information_schema' ORDER BY 1 LIMIT 500")) {
            while (r.next()) {
                if (r.getString(1).matches("[a-z_][a-z0-9_]{0,62}\\.[a-z_][a-z0-9_]{0,62}")) {
                    names.add(r.getString(1));
                }
            }
        }
        return names;
    }

    private static boolean owned(Connection c, String ownerToken) throws SQLException {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = current_database()")) {
            return r.next() && String.valueOf(r.getString(1)).contains(ownerToken);
        }
    }

    /** 未定の表は、期待なしで実際だけを記録する。指摘にはしない。 */
    private static void undecided(Connection c, Set<String> open, Set<String> existing, Role role, List<Reach> cells)
            throws SQLException {
        try (Statement s = c.createStatement()) {
            for (String table : open) {
                if (existing.contains(table) && safe(table)) {
                    cells.add(new Reach(table, false, role.name(), null, null, readable(s, table), writable(s, table)));
                }
            }
        }
    }

    /** SQL の文字列に入れてよい名前。対象の DB の表の名前は、信用しない。 */
    private static boolean safe(String table) {
        return table.matches("[a-z_][a-z0-9_]{0,62}\\.[a-z_][a-z0-9_]{0,62}");
    }

    /**
     * 名前の型に当てはまる表を、期待値に足す。表ごとの指定と未定が優先。型が重なる場合は、固定の文字が多い方。
     */
    static List<Table> expand(List<Table> patterns, Set<String> existing, Set<String> fixed) {
        List<Table> added = new ArrayList<>();
        for (String name : existing) {
            if (fixed.contains(name) || !safe(name)) {
                continue;
            }
            patterns.stream().filter(p -> matches(p.name(), name))
                    .max(Comparator.comparingInt((Table p) -> p.name().replace("*", "").length()))
                    .ifPresent(p -> added.add(new Table(name, p.pii(), p.read(), p.write())));
        }
        return added;
    }

    private static boolean matches(String pattern, String name) {
        return name.matches(Arrays.stream(pattern.split("\\*", -1)).map(Pattern::quote)
                .collect(Collectors.joining(".*")));
    }

    private static void columns(DataScan scan, Statement s, Table t, Role role, String location) throws SQLException {
        for (var column : t.columns().entrySet()) {
            // 表と列の名前は validate で安全な形に限っている
            try (ResultSet r = s.executeQuery("SELECT has_column_privilege('" + t.name() + "', '" + column.getKey()
                    + "', 'SELECT')")) {
                if (r.next() && r.getBoolean(1) && !column.getValue().contains(role.name())) {
                    scan.add("PG-AUTHZ-COLUMN", "HIGH", location + "/" + column.getKey(), "読んではいけない列を、利用者が読める",
                            Map.of("principal", role.name()));
                }
            } catch (SQLException e) {
                if (!"42501".equals(e.getSQLState())) {
                    throw e;
                }
            }
        }
    }

    /** 行の制限が、この利用者に効くか。所有者、BYPASSRLS、管理者には効かない。 */
    private static boolean limited(Connection c, String table) throws SQLException {
        try (var p = c.prepareStatement("SELECT t.relrowsecurity AND NOT r.rolsuper AND NOT r.rolbypassrls "
                + "AND (t.relforcerowsecurity OR NOT pg_has_role(current_user, t.relowner, 'USAGE')) "
                + "FROM pg_class t, pg_roles r WHERE t.oid = to_regclass(?) AND r.rolname = current_user")) {
            p.setString(1, table);
            try (ResultSet r = p.executeQuery()) {
                return r.next() && r.getBoolean(1);
            }
        }
    }

    /** 個人情報らしい名前の列がある表。行の値は読まない。候補なので、人が確かめる。 */
    public static List<String> piiCandidates(Config config, String ownerToken, Function<String, String> env)
            throws SQLException {
        tables(config, ownerToken, env);
        Role first = config.roles().get(0);
        String user = env.apply(first.userEnv());
        String password = env.apply(first.passwordEnv());
        String ssl = config.sslmode() == null ? "require" : config.sslmode();
        if (ssl.equals("require") && lacksTls(config, user, password)) {
            ssl = "disable";
        }
        List<String> found = new ArrayList<>();
        try (Connection c = connect(config, ssl, user, password); Statement s = c.createStatement();
                ResultSet r = s.executeQuery("SELECT n.nspname || '.' || c.relname, string_agg(a.attname, ', ') "
                        + "FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
                        + "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE a.attnum > 0 AND NOT a.attisdropped "
                        + "AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND n.nspname NOT LIKE 'pg\\_%' "
                        + "AND n.nspname <> 'information_schema' AND a.attname ~* "
                        + "'(mail|phone|(^|_)tel($|_)|address|birth|(full|first|last)_?name|^name$|card|postal|zip)' "
                        + "GROUP BY 1 ORDER BY 1 LIMIT 500")) {
            while (r.next()) {
                if (safe(r.getString(1))) {
                    found.add(r.getString(1) + ": " + r.getString(2));
                }
            }
        }
        return found;
    }

    private static boolean writable(Statement s, String table) throws SQLException {
        // 表の名前は validate で英小文字、数字、_ だけに限っている
        try (ResultSet r = s.executeQuery(
                "SELECT has_table_privilege('" + table + "', 'INSERT, UPDATE, DELETE, TRUNCATE')")) {
            return r.next() && r.getBoolean(1);
        } catch (SQLException e) {
            if ("42501".equals(e.getSQLState())) {
                return false;
            }
            throw e;
        }
    }

    private static void role(DataScan scan, Connection c, Config config, Role role, String base, List<Reach> cells)
            throws SQLException {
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
                boolean mayRead = t.read().contains(role.name());
                boolean mayWrite = t.write().contains(role.name());
                boolean read = readable(s, t.name());
                boolean write = writable(s, t.name());
                cells.add(new Reach(t.name(), t.pii(), role.name(), mayRead, mayWrite, read, write));
                if (!mayRead && read) {
                    scan.add(t.pii() ? "PG-PII-REACH" : "PG-AUTHZ-READ", "HIGH", location,
                            t.pii() ? "個人情報のある表を、許可外の利用者が読める" : "許可のない利用者が表を読める", who);
                }
                if (t.columns() != null) {
                    columns(scan, s, t, role, location);
                }
                if (t.rowLimited() != null && t.rowLimited().contains(role.name()) && read && !limited(c, t.name())) {
                    scan.add("PG-AUTHZ-ROW", "HIGH", location, "行の制限が効かない利用者がいる", who);
                }
                if (!mayWrite && write) {
                    scan.add("PG-AUTHZ-WRITE", "HIGH", location, "許可のない利用者が表を書き換えられる", who);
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
