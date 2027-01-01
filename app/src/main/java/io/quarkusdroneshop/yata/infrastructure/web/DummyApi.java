package io.quarkusdroneshop.yata.infrastructure.web;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.run.Targets;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import java.io.IOException;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/**
 * 練習用の対象の登録と、初期化。どちらも手元モードだけで使う。
 * ダミーの起動は deploy/dummy.sh が行う。ここでは登録と、所有確認の値の受け渡しだけをする。
 */
@Path("/api/admin")
public class DummyApi {

    private static final String CONFIRM = "初期化する";
    private static final String SITE = "dummy";

    public record Kind(String kind) {}

    public record Reset(String confirm) {}

    private final Db db;
    private final Caller caller;

    @ConfigProperty(name = "yata.mode")
    String mode;
    /** このリポジトリの場所。手元の起動でだけ指定する。 */
    @ConfigProperty(name = "yata.dummy-home")
    Optional<String> home;
    @ConfigProperty(name = "yata.files-dir")
    String filesDir;

    DummyApi(Db db, Caller caller) {
        this.db = db;
        this.caller = caller;
    }

    @jakarta.inject.Inject
    io.quarkusdroneshop.yata.infrastructure.data.SiteSecrets secrets;

    @GET
    @Path("/dummy")
    public Map<String, Object> available() {
        caller.admin();
        return Map.of("dummy", local() && home.isPresent(), "reset", local());
    }

    @POST
    @Path("/dummy")
    public List<String> register(Kind body) throws IOException {
        caller.admin();
        if (!local() || home.isEmpty()) {
            throw new BadRequestException("ダミーの登録は、手元の開発用の起動だけで使えます");
        }
        var root = java.nio.file.Path.of(home.get()).toAbsolutePath();
        var data = root.resolve("deploy/local/work/dummy");
        Files.createDirectories(data);
        List<String> names = new ArrayList<>();
        for (var target : targets(body.kind(), root, data).entrySet()) {
            add(target.getKey(), Db.tree(target.getValue()), data);
            names.add(target.getKey());
        }
        db.audit(caller.name(), "ダミーの登録", null, String.join(", ", names));
        return names;
    }

    /** 対象と結果を消す。操作の記録、担当サイト、ログインと影響シミュレーションの設定は残す。 */
    @POST
    @Path("/reset")
    public void reset(Reset body) {
        caller.admin();
        if (!local()) {
            throw new BadRequestException("初期化は、手元モードだけで使えます");
        }
        if (!CONFIRM.equals(body.confirm())) {
            throw new BadRequestException("確認の言葉が違います");
        }
        if (db.first("SELECT 1 AS x FROM job WHERE status IN ('QUEUED', 'RUNNING') LIMIT 1") != null) {
            throw new BadRequestException("診断の実行中と待ちがある間は、初期化できません");
        }
        // 1つの文にまとめ、途中で失敗した時に一部だけ消えないようにする
        db.update("TRUNCATE screenshot, job, schedule, fix_notice, finding, exclusion, notification, run, target");
        db.update("DELETE FROM setting WHERE key IN ('datapaths', 'detection') OR key LIKE 'apitest:%' "
                + "OR key LIKE 'authz:%' OR key LIKE 'permissions:%' OR key LIKE 'permdraft:%' "
                + "OR key LIKE 'mcppin:%' OR key LIKE 'import:%' OR key LIKE 'kafkaexpect:%' OR key LIKE 'approvalrequired:%' OR key LIKE 'configpending:%' OR key LIKE 'confighistory:%' OR key LIKE 'crawl:%' OR key LIKE 'deps:%' OR key LIKE 'vex:%' OR key LIKE 'openapi:%' OR key LIKE 'label:%' OR key LIKE 'hold:%'");
        db.audit(caller.name(), "初期化", null, null);
    }

    /**
     * 手元の起動で、練習用のダミーの URL を登録した場合の、所有確認の値。ダミーは自分の名前の値だけを返すので、
     * 新しい名前で登録した対象にも同じ値を使う。ダミー以外の URL では空。
     */
    Optional<String> ownerToken(JsonNode config) throws IOException {
        if (!local() || home.isEmpty()) {
            return Optional.empty();
        }
        var root = java.nio.file.Path.of(home.get()).toAbsolutePath();
        Map<Integer, String> dummies = new LinkedHashMap<>(Map.of(18506, "dummy-mcp-bad", 18507, "dummy-mcp-fixed",
                18510, "dummy-iceberg-bad", 18511, "dummy-iceberg-fixed", 18530, "dummy-quarkus"));
        var patterns = root.resolve("dummy/patterns.json");
        if (Files.exists(patterns)) {
            for (JsonNode p : Db.JSON.readTree(Files.readString(patterns))) {
                dummies.put(p.path("port").asInt(), p.path("name").asText());
            }
        }
        for (String kind : List.of("web", "mcp", "iceberg")) {
            var url = java.net.URI.create(config.path(kind).path("baseUrl").asText(""));
            if (("localhost".equals(url.getHost()) || "127.0.0.1".equals(url.getHost()))
                    && dummies.containsKey(url.getPort())) {
                var data = root.resolve("deploy/local/work/dummy");
                Files.createDirectories(data);
                var file = data.resolve(dummies.get(url.getPort()) + ".token");
                String token = Files.exists(file) ? Files.readString(file).strip() : "";
                if (!token.matches("yata-owner-[0-9a-f]{48}")) {
                    token = newToken();
                    Files.writeString(file, token);
                }
                return Optional.of(token);
            }
        }
        return Optional.empty();
    }

    /** ログインのある Web のダミーを、ログインの設定なしで登録した場合は、ダミー用の設定を入れる。 */
    void completeLogin(String site, JsonNode config) throws IOException {
        if (!local() || home.isEmpty() || !(config.path("web") instanceof com.fasterxml.jackson.databind.node.ObjectNode web) || web.has("login")) {
            return;
        }
        var url = java.net.URI.create(web.path("baseUrl").asText(""));
        var patterns = java.nio.file.Path.of(home.get()).toAbsolutePath().resolve("dummy/patterns.json");
        if (!("localhost".equals(url.getHost()) || "127.0.0.1".equals(url.getHost())) || !Files.exists(patterns)) {
            return;
        }
        for (JsonNode p : Db.JSON.readTree(Files.readString(patterns))) {
            if (p.path("port").asInt() == url.getPort() && !"none".equals(p.path("login").asText())) {
                web.set("login", Db.tree(login(web.path("baseUrl").asText(), p.path("login").asText())));
            }
        }
    }

    /** ダミーの記録なら、ログインの環境変数の名前を足す。ほかの対象の名前は、利用者が指定する。 */
    io.quarkusdroneshop.yata.infrastructure.run.Recorder.Recording withNames(
            io.quarkusdroneshop.yata.infrastructure.run.Recorder.Recording found) throws IOException {
        if (found.login().isEmpty()) {
            return found;
        }
        var url = java.net.URI.create(found.login().get("pageUrl"));
        var config = Db.tree(Map.of("web", Map.of("baseUrl", url.getScheme() + "://" + url.getAuthority())));
        completeLogin(SITE, config);
        var names = config.path("web").path("login");
        for (String key : List.of("usernameEnv", "passwordEnv", "totpEnv")) {
            if (names.has(key)) {
                found.login().put(key, names.path(key).asText());
            }
        }
        return found;
    }

    /**
     * 手元の起動で、管理者がダミーの URL の対象を登録や変更する場合は、担当サイトの名前に関係なく、
     * ダミー専用の名前 (YATA_SECRET_DUMMY_) を使えるようにする。ほかの名前は、これまでどおり割り当てが要る。
     */
    void allowDummySecrets(String site, JsonNode config) throws IOException {
        if (ownerToken(config).isEmpty()) {
            return;
        }
        var used = io.quarkusdroneshop.yata.infrastructure.data.SiteSecrets.names(config);
        used.removeIf(n -> !n.startsWith("YATA_SECRET_DUMMY_"));
        var names = secrets.allowed(site);
        if (names.addAll(used)) {
            secrets.save(site, names);
            db.audit(caller.name(), "ダミーの秘密の値の名前を割り当て", null, site);
        }
    }

    private static Map<String, Object> login(String url, String kind) {
        Map<String, Object> login = new LinkedHashMap<>(Map.of("pageUrl", url + "/", "usernameEnv", secret("USER"),
                "passwordEnv", secret("PASSWORD"), "loggedInText", "ログイン中", "checkPath", "/"));
        if ("totp".equals(kind)) {
            login.put("totpEnv", secret("TOTP"));
        }
        return login;
    }

    private static String newToken() {
        byte[] random = new byte[24];
        new SecureRandom().nextBytes(random);
        return "yata-owner-" + HexFormat.of().formatHex(random);
    }

    private boolean local() {
        return "local".equals(mode);
    }

    /** 所有確認の値は、前に渡した値があれば使い直す。起動済みの Postgres のダミーが、そのまま使えるように。 */
    private void add(String name, JsonNode config, java.nio.file.Path data) throws IOException {
        var file = data.resolve(name + ".token");
        Map<String, Object> saved = db.first("SELECT site, ownership_token FROM target WHERE name = ?", name);
        if (saved != null) {
            if (SITE.equals(saved.get("site"))) {
                Files.writeString(file, (String) saved.get("ownership_token"));
            }
            return;
        }
        Targets.validate(config);
        // ダミーのサイトには、ダミーが使う名前を割り当てる
        var names = secrets.allowed(SITE);
        names.addAll(io.quarkusdroneshop.yata.infrastructure.data.SiteSecrets.names(config));
        secrets.save(SITE, names);
        String token = Files.exists(file) ? Files.readString(file).strip() : "";
        if (!token.matches("yata-owner-[0-9a-f]{48}")) {
            token = newToken();
        }
        db.update("INSERT INTO target (name, site, environment, status, config, ownership_token, requested_by, "
                + "approved_by) VALUES (?, ?, '検証', 'ACTIVE', ?::jsonb, ?, ?, ?) ON CONFLICT DO NOTHING",
                name, SITE, config, token, caller.name(), caller.name());
        Files.writeString(file, token);
    }

    private Map<String, Object> targets(String kind, java.nio.file.Path root, java.nio.file.Path data)
            throws IOException {
        Map<String, Object> targets = new LinkedHashMap<>();
        switch (kind == null ? "" : kind) {
            case "web" -> {
                for (JsonNode p : Db.JSON.readTree(Files.readString(root.resolve("dummy/patterns.json")))) {
                    String url = "http://localhost:" + p.path("port").asInt();
                    Map<String, Object> web = new LinkedHashMap<>(Map.of("baseUrl", url, "startPath", "/",
                            "maxMinutes", 3, "screens", List.of(),
                            "excludes", List.of(Map.of("pattern", "/logout", "reason", "ログアウトする"))));
                    if (!"none".equals(p.path("login").asText())) {
                        web.put("login", login(url, p.path("login").asText()));
                    }
                    targets.put(p.path("name").asText(), Map.of("web", web));
                }
            }
            case "data" -> data(targets);
            case "kafka" -> {
                if (!Files.exists(java.nio.file.Path.of(filesDir).resolve("probe.json"))) {
                    throw new BadRequestException("先に deploy/dummy.sh up kafka を実行してください");
                }
                targets.put("dummy-kafka", Map.of("kafka", Map.of("configFile", "probe.json")));
            }
            case "image" -> targets.put("dummy-image",
                    Map.of("image", Map.of("ref", image(data, "registry.log", "signed", 15055, "image"))));
            // 画面とコンポーネントの両方を、1つの対象で診断する
            case "quarkus" -> targets.put("dummy-quarkus", Map.of(
                    "web", Map.of("baseUrl", "http://localhost:18530", "startPath", "/", "maxMinutes", 3,
                            "screens", List.of(), "excludes", List.of()),
                    "image", Map.of("ref", image(data, "quarkus-registry.log", "quarkus", 15056, "quarkus"))));
            default -> throw new BadRequestException("web、data、kafka、image、quarkus のどれかを指定してください");
        }
        return targets;
    }

    /** 試験用のレジストリが出した sha256 を読む。 */
    private static String image(java.nio.file.Path data, String file, String name, int port, String kind)
            throws IOException {
        var log = data.resolve(file);
        if (Files.exists(log)) {
            for (String line : Files.readAllLines(log)) {
                String[] part = line.split(" ");
                if (part.length == 2 && name.equals(part[0]) && part[1].matches("sha256:[0-9a-f]{64}")) {
                    return "localhost:" + port + "/" + name + "@" + part[1];
                }
            }
        }
        throw new BadRequestException("先に deploy/dummy.sh up " + kind + " を実行してください");
    }

    private static String secret(String name) {
        return "YATA_SECRET_DUMMY_" + name;
    }

    private static Map<String, Object> role(String name, String user) {
        return Map.of("name", name, "userEnv", secret(user), "passwordEnv", secret("DB_PASSWORD"));
    }

    private static Map<String, Object> table(String name, boolean pii, List<String> read, List<String> write) {
        Map<String, Object> table = new LinkedHashMap<>(Map.of("name", name, "pii", pii, "read", read));
        if (write != null) {
            table.put("write", write);
        }
        return table;
    }

    /** データ基盤の練習用。弱点ありと直した形の組。 */
    private static void data(Map<String, Object> targets) {
        List<String> both = List.of("一般", "管理者");
        List<String> admin = List.of("管理者");
        var roles = List.of(role("一般", "DB_USER"), role("管理者", "DB_ADMIN"));
        var tables = List.of(table("public.orders", false, both, admin), table("public.customers", true, admin, admin));
        var administrator = Map.of("name", "管理者", "tokenEnv", secret("MCP_ADMIN"));
        var user = Map.of("name", "一般", "tokenEnv", secret("MCP_USER"));
        var cold = List.of(table("sales.orders", false, both, null), table("sales.customers", true, admin, null));
        var tools = List.of(Map.of("name", "search_orders", "allow", both),
                Map.of("name", "delete_order", "allow", admin));
        int step = 0;
        for (String suffix : List.of("bad", "fixed")) {
            targets.put("dummy-pg-" + suffix, Map.of("postgres", Map.of("host", "localhost", "port", 18508 + step,
                    "database", "shop", "roles", roles, "tables", tables)));
            targets.put("dummy-iceberg-" + suffix, Map.of("iceberg", Map.of(
                    "baseUrl", "http://localhost:" + (18510 + step), "namespace", "sales",
                    "roles", List.of(administrator, user), "tables", cold)));
            targets.put("dummy-mcp-" + suffix, Map.of("mcp", Map.of(
                    "baseUrl", "http://localhost:" + (18506 + step), "path", "/mcp",
                    "roles", List.of(user, administrator), "tools", tools)));
            step++;
        }
    }
}
