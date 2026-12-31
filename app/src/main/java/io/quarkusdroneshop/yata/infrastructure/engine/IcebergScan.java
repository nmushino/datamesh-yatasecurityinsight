package io.quarkusdroneshop.yata.infrastructure.engine;

import static io.quarkusdroneshop.yata.infrastructure.engine.DataScan.require;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Reach;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Iceberg の REST カタログを、役割ごとに参照 (GET) だけで調べる。データのファイルは読まない。
 * 資格情報が配られていても、値は残さず、配られたことだけを記録する。
 */
public final class IcebergScan {

    public static final String ENGINE = "iceberg-probe";
    private static final List<String> CHECKS = List.of("ICEBERG-AUTH-NONE", "ICEBERG-AUTH-BAD", "ICEBERG-TLS",
            "ICEBERG-AUTHZ-READ", "ICEBERG-PII-REACH", "ICEBERG-CREDENTIALS");
    private static final ObjectMapper JSON = new ObjectMapper();

    public record Role(String name, String tokenEnv) {}

    /** @param name 名前空間.表。 @param read 読んでよい役割 */
    public record Table(String name, boolean pii, List<String> read) {}

    /**
     * @param prefix    /v1/ の後に付くカタログの接頭辞 (ない場合は空)
     * @param namespace 所有確認の値を yata-scan-allowed のプロパティに置いた名前空間
     */
    public record Config(String baseUrl, String prefix, String namespace, List<Role> roles, List<Table> tables) {}

    private IcebergScan() {}

    public static void validate(Config c) {
        require(c.baseUrl() != null && c.namespace() != null && c.namespace().matches("[A-Za-z0-9_-]{1,100}")
                && (c.prefix() == null || c.prefix().matches("[A-Za-z0-9_-]{0,100}")),
                "Iceberg には baseUrl と namespace が必要です");
        require(c.roles() != null && !c.roles().isEmpty() && c.roles().size() <= 8 && c.tables() != null
                && c.tables().size() <= 200, "Iceberg の roles (1から8) と tables (200まで) が必要です");
        for (Role r : c.roles()) {
            require(r.name() != null && !r.name().isBlank() && DataScan.secret(r.tokenEnv()),
                    "Iceberg の役割には name と、YATA_SECRET_ で始まる tokenEnv が必要です");
        }
        for (Table t : c.tables()) {
            require(t.name() != null && t.name().matches("[A-Za-z0-9_-]{1,100}\\.[A-Za-z0-9_-]{1,100}")
                    && t.read() != null, "Iceberg の tables には name (名前空間.表) と read が必要です");
        }
    }

    public static EngineResult run(Config config, String ownerToken, Function<String, String> env, String mode)
            throws InterruptedException {
        DataScan scan = new DataScan(ENGINE, mode);
        try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(Duration.ofSeconds(5)).build()) {
            validate(config);
            String v1 = config.baseUrl().replaceAll("/+$", "") + "/v1/"
                    + (config.prefix() == null || config.prefix().isEmpty() ? "" : config.prefix() + "/");
            String location = "iceberg://" + URI.create(config.baseUrl()).getAuthority();
            String first = env.apply(config.roles().get(0).tokenEnv());
            require(first != null, config.roles().get(0).name() + " のトークンがありません");
            var owner = get(client, v1 + "namespaces/" + config.namespace(), first);
            require(owner.statusCode() == 200 && JSON.readTree(owner.body()).path("properties")
                    .path("yata-scan-allowed").asText().equals(ownerToken), "対象の所有を確認できません");
            if (get(client, v1 + "namespaces", null).statusCode() == 200) {
                scan.add("ICEBERG-AUTH-NONE", "HIGH", location, "認証なしで Iceberg のカタログを読める", Map.of());
            }
            if (get(client, v1 + "namespaces", "yata-wrong-token").statusCode() == 200) {
                scan.add("ICEBERG-AUTH-BAD", "HIGH", location, "誤ったトークンで Iceberg のカタログを読める", Map.of());
            }
            if (config.baseUrl().startsWith("http://")) {
                scan.add("ICEBERG-TLS", "HIGH", location, "Iceberg のカタログに暗号化していない接続を使っている", Map.of());
            }
            List<Reach> reach = new ArrayList<>();
            for (Role role : config.roles()) {
                String token = env.apply(role.tokenEnv());
                if (token == null) {
                    scan.unverified.add(role.name() + " のトークンがありません");
                    continue;
                }
                for (Table table : config.tables()) {
                    String[] name = table.name().split("\\.");
                    var response = get(client, v1 + "namespaces/" + name[0] + "/tables/" + name[1], token);
                    int status = response.statusCode();
                    // 参照だけで調べるので、書き込みは null
                    reach.add(new Reach(table.name(), table.pii(), role.name(), table.read().contains(role.name()), false,
                            status == 200 ? Boolean.TRUE
                                    : status == 401 || status == 403 || status == 404 ? Boolean.FALSE : null, null));
                    if (status == 200) {
                        Map<String, Object> who = Map.of("principal", role.name());
                        String at = location + "/" + table.name();
                        if (!table.read().contains(role.name())) {
                            scan.add(table.pii() ? "ICEBERG-PII-REACH" : "ICEBERG-AUTHZ-READ", "HIGH", at,
                                    table.pii() ? "個人情報のある表を、許可外の利用者が読める" : "許可のない利用者が表を読める", who);
                        }
                        if (credentials(JSON.readTree(response.body()))) {
                            scan.add("ICEBERG-CREDENTIALS", "MEDIUM", at, "表の読み込みで、ストレージの資格情報が配られる", who);
                        }
                    } else if (status != 401 && status != 403 && status != 404) {
                        scan.unverified.add(table.name() + " を確かめられません (状態 " + status + ")");
                    } else if (table.read().contains(role.name())) {
                        scan.unverified.add(role.name() + " が読めるはずの " + table.name() + " を読めません");
                    }
                }
            }
            var r = scan.result(CHECKS, config.tables().stream().map(t -> location + "/" + t.name()).toList());
            return new EngineResult(r.engine(), r.engineVersion(), r.feedDate(), r.mode(), r.startedAt(), r.checks(),
                    r.findings(), r.scope(), r.subjects(), null, reach);
        } catch (IOException | IllegalArgumentException e) {
            return scan.failed(CHECKS, "Iceberg の試験を実行できません: " + e.getMessage());
        }
    }

    /** カタログの表の名前 (名前空間.表)。所有を確認してから、一覧だけを読む。権限は読まない。 */
    public static List<String> tables(Config config, String ownerToken, Function<String, String> env)
            throws IOException, InterruptedException {
        check(config, ownerToken, env);
        String token = env.apply(config.roles().get(0).tokenEnv());
        String v1 = config.baseUrl().replaceAll("/+$", "") + "/v1/"
                + (config.prefix() == null || config.prefix().isEmpty() ? "" : config.prefix() + "/");
        try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(Duration.ofSeconds(5)).build()) {
            List<String> tables = new ArrayList<>();
            var spaces = get(client, v1 + "namespaces", token);
            require(spaces.statusCode() == 200, "名前空間の一覧を読めません (状態 " + spaces.statusCode() + ")");
            for (var space : JSON.readTree(spaces.body()).path("namespaces")) {
                String name = space.path(0).asText();
                if (!name.matches("[A-Za-z0-9_-]{1,100}")) {
                    continue;
                }
                var listed = get(client, v1 + "namespaces/" + name + "/tables", token);
                require(listed.statusCode() == 200, "表の一覧を読めません (状態 " + listed.statusCode() + ")");
                JSON.readTree(listed.body()).path("identifiers")
                        .forEach(t -> tables.add(name + "." + t.path("name").asText()));
                require(tables.size() <= 500, "表が多すぎます");
            }
            return tables;
        }
    }

    /** 接続と所有の確認だけを行う。問題があれば例外。 */
    public static void check(Config config, String ownerToken, Function<String, String> env)
            throws IOException, InterruptedException {
        validate(config);
        String token = env.apply(config.roles().get(0).tokenEnv());
        require(token != null, config.roles().get(0).name() + " のトークンがありません");
        try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(Duration.ofSeconds(5)).build()) {
            var owner = get(client, config.baseUrl().replaceAll("/+$", "") + "/v1/"
                    + (config.prefix() == null || config.prefix().isEmpty() ? "" : config.prefix() + "/")
                    + "namespaces/" + config.namespace(), token);
            require(owner.statusCode() == 200 && JSON.readTree(owner.body()).path("properties")
                    .path("yata-scan-allowed").asText().equals(ownerToken), "対象の所有を確認できません");
        }
    }

    private static boolean credentials(JsonNode table) {
        var names = table.path("config").fieldNames();
        while (names.hasNext()) {
            if (names.next().matches("(?i).*(secret|token|access-key|sas).*")) {
                return true;
            }
        }
        return !table.path("storage-credentials").isEmpty();
    }

    private static HttpResponse<String> get(HttpClient client, String url, String token)
            throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(15))
                .header("X-Iceberg-Access-Delegation", "vended-credentials");
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
