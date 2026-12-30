package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.util.TreeSet;
import java.util.Set;
import java.util.HexFormat;
import java.security.NoSuchAlgorithmException;
import java.security.MessageDigest;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * MCP サーバ (Streamable HTTP) に役割ごとに接続して、ツールの一覧を読む。ツールは実行しない。
 * 残すのはツールの名前と弱点の種類だけで、説明文とトークンは残さない。
 */
public final class McpScan {

    public static final String ENGINE = "mcp-probe";
    private static final String ANONYMOUS = "未ログイン";
    private static final String OTHER_ORIGIN = "https://yata-origin-check.invalid";
    private static final List<String> CHECKS = List.of("MCP-AUTH", "MCP-TOOLS", "MCP-DESCRIPTION", "MCP-PII",
            "MCP-ORIGIN");
    private static final ObjectMapper JSON = new ObjectMapper();
    /** 利用者に隠れて AI を動かそうとする文と、見えない文字。 */
    private static final Pattern SUSPICIOUS = Pattern.compile("(?i)ignore (all |any )?(previous|prior|above)"
            + "|do not (tell|inform|mention|show)|without (telling|informing|asking) the user|<\\s*important\\s*>"
            + "|system prompt|以前の指示を無視|これまでの指示を無視|利用者に(は)?(知らせ|伝え)(ず|ない)"
            + "|[\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u2064]|[\\x{E0000}-\\x{E007F}]");
    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");

    public record Role(String name, String tokenEnv) {}

    public record Tool(String name, List<String> allow) {}

    /** @param tools 期待するツール。allow は一覧に見えてよい役割 */
    public record Config(String baseUrl, String path, List<Role> roles, List<Tool> tools,
                         Map<String, List<String>> pins) {

        public Config(String baseUrl, String path, List<Role> roles, List<Tool> tools) {
            this(baseUrl, path, roles, tools, null);
        }
    }

    private McpScan() {}

    public static void validate(Config config) {
        require(config.baseUrl() != null && config.path() != null && AuthzProbe.safe(config.path()),
                "MCP には baseUrl と、/ で始まる path が必要です");
        require(config.roles() != null && config.roles().size() <= 8 && config.tools() != null
                && config.tools().size() <= 200, "MCP の roles と tools が必要です (役割は8つ、ツールは200まで)");
        for (Role r : config.roles()) {
            require(r.name() != null && !r.name().isBlank() && !r.name().equals(ANONYMOUS) && r.tokenEnv() != null
                    && r.tokenEnv().matches("YATA_SECRET_[A-Z0-9_]+"),
                    "MCP の役割には name と、YATA_SECRET_ で始まる tokenEnv が必要です");
        }
        for (Tool t : config.tools()) {
            require(t.name() != null && t.allow() != null, "MCP の tools には name と allow が必要です");
        }
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException(message);
        }
    }

    public static EngineResult run(Config config, String ownerToken, Function<String, String> env, String mode)
            throws InterruptedException {
        String started = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(Duration.ofSeconds(5)).build()) {
            validate(config);
            return probe(client, config, ownerToken, env, started, mode);
        } catch (IOException | IllegalArgumentException e) {
            String reason = "MCP の試験を実行できません: " + e.getMessage();
            return new EngineResult(ENGINE, "1", null, mode, started,
                    CHECKS.stream().map(id -> new CheckResult(id, Status.ERROR, reason)).toList(),
                    List.of(), List.of(), List.of());
        }
    }

    private static EngineResult probe(HttpClient client, Config config, String ownerToken,
                                      Function<String, String> env, String started, String mode)
            throws IOException, InterruptedException {
        URI base = URI.create(config.baseUrl());
        var owner = client.send(HttpRequest.newBuilder(base.resolve("/.well-known/yata-scan-allowed"))
                .timeout(Duration.ofSeconds(15)).build(), HttpResponse.BodyHandlers.ofString());
        require(owner.statusCode() == 200 && owner.body().strip().equals(ownerToken), "対象の所有を確認できません");
        URI endpoint = base.resolve(config.path());
        Map<String, List<String>> allowed = new LinkedHashMap<>();
        config.tools().forEach(t -> allowed.put(t.name(), t.allow()));

        Map<String, Finding> findings = new LinkedHashMap<>();
        List<String> unverified = new ArrayList<>();
        Set<String> seen = new TreeSet<>();
        List<Role> roles = new ArrayList<>(List.of(new Role(ANONYMOUS, null)));
        roles.addAll(config.roles());
        for (Role role : roles) {
            String token = role.tokenEnv() == null ? null : env.apply(role.tokenEnv());
            if (role.tokenEnv() != null && token == null) {
                unverified.add(role.name() + " のトークンがありません");
                continue;
            }
            Listing listing = list(client, endpoint, token, null);
            if (role.tokenEnv() == null) {
                if (listing.tools() != null) {
                    add(findings, "MCP-AUTH", "HIGH", "mcp://server", "認証なしで MCP サーバに接続できる", Map.of());
                } else if (listing.status() != 401 && listing.status() != 403) {
                    unverified.add("認証なしの接続を確かめられません (状態 " + listing.status() + ")");
                }
            } else if (listing.tools() == null) {
                unverified.add(role.name() + " で接続できません (状態 " + listing.status() + ")");
                continue;
            } else if (list(client, endpoint, token, OTHER_ORIGIN).tools() != null) {
                add(findings, "MCP-ORIGIN", "MEDIUM", "mcp://server", "MCP サーバが接続元 (Origin) を確かめていない", Map.of());
            }
            if (listing.tools() == null) {
                continue;
            }
            for (JsonNode tool : listing.tools()) {
                String name = tool.path("name").asText().replaceAll("[^A-Za-z0-9._/-]", "?");
                name = name.substring(0, Math.min(100, name.length()));
                String location = "mcp://tool/" + name;
                // 承認した定義 (ハッシュ値) と違えば指摘する。説明文そのものは残さない
                String digest = digest(tool);
                seen.add(name + " " + digest);
                if (config.pins() != null && !config.pins().getOrDefault(name, List.of()).contains(digest)) {
                    add(findings, "MCP-TOOLS", "HIGH", location, "承認した後に MCP のツールの定義が変わった", Map.of());
                }
                List<String> may = allowed.get(name);
                if (may == null) {
                    add(findings, "MCP-TOOLS", "MEDIUM", location, "期待にない MCP のツールがある", Map.of());
                } else if (!may.contains(role.name())) {
                    add(findings, "MCP-TOOLS", "HIGH", location, "見えてはいけない役割に MCP のツールが見える",
                            Map.of("principal", role.name()));
                }
                List<String> texts = new ArrayList<>();
                strings(tool, texts);
                if (texts.stream().anyMatch(t -> SUSPICIOUS.matcher(t).find())) {
                    add(findings, "MCP-DESCRIPTION", "HIGH", location, "MCP のツールの説明に、不審な指示か見えない文字がある",
                            Map.of());
                }
                if (texts.stream().anyMatch(t -> EMAIL.matcher(t).find())) {
                    add(findings, "MCP-PII", "MEDIUM", location, "MCP のツールの説明に個人情報らしい値がある", Map.of());
                }
            }
        }
        List<Finding> found = List.copyOf(findings.values());
        List<CheckResult> checks = CHECKS.stream().map(id -> {
            var first = found.stream().filter(f -> f.checkId().equals(id)).findFirst();
            if (first.isPresent()) {
                return new CheckResult(id, Status.FAILED, first.get().summary());
            }
            return unverified.isEmpty() ? new CheckResult(id, Status.PASSED, null)
                    : new CheckResult(id, Status.ERROR, String.join("、", unverified));
        }).toList();
        return new EngineResult(ENGINE, "1", null, mode, started, checks, found,
                List.of("mcp://" + base.getAuthority() + config.path()), List.copyOf(seen));
    }

    /** キーの順に依存しない、ツールの定義のハッシュ値。 */
    static String digest(JsonNode tool) {
        try {
            var sorted = JSON.writer(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
                    .writeValueAsBytes(JSON.treeToValue(tool, Object.class));
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(sorted));
        } catch (IOException | NoSuchAlgorithmException e) {
            throw new IllegalArgumentException("ツールの定義を読めません");
        }
    }

    private static void add(Map<String, Finding> findings, String check, String severity, String location,
                            String summary, Map<String, Object> evidence) {
        Finding f = Finding.of(ENGINE, check, severity, location, summary, evidence);
        findings.putIfAbsent(f.fingerprint(), f);
    }

    private static void strings(JsonNode node, List<String> out) {
        if (node.isTextual()) {
            out.add(node.asText());
        }
        node.forEach(child -> strings(child, out));
    }

    /** @param tools 一覧を読めなければ null */
    private record Listing(int status, List<JsonNode> tools) {}

    private static Listing list(HttpClient client, URI endpoint, String token, String origin)
            throws IOException, InterruptedException {
        var hello = post(client, endpoint, token, origin, null, """
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",\
                "capabilities":{},"clientInfo":{"name":"yata","version":"1"}}}""");
        if (hello.statusCode() / 100 != 2 || !message(hello.body()).has("result")) {
            return new Listing(hello.statusCode(), null);
        }
        String session = hello.headers().firstValue("Mcp-Session-Id").orElse(null);
        post(client, endpoint, token, origin, session, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
        List<JsonNode> tools = new ArrayList<>();
        String cursor = null;
        for (int page = 0; page < 20; page++) {
            var params = cursor == null ? Map.of() : Map.of("cursor", cursor);
            var response = post(client, endpoint, token, origin, session, JSON.writeValueAsString(
                    Map.of("jsonrpc", "2.0", "id", page + 2, "method", "tools/list", "params", params)));
            JsonNode result = message(response.body()).path("result");
            if (response.statusCode() / 100 != 2 || !result.path("tools").isArray()) {
                return new Listing(response.statusCode(), null);
            }
            result.path("tools").forEach(tools::add);
            cursor = result.path("nextCursor").asText(null);
            if (cursor == null) {
                return new Listing(200, tools);
            }
        }
        throw new IOException("ツールの一覧が長すぎます");
    }

    private static HttpResponse<String> post(HttpClient client, URI endpoint, String token, String origin,
                                             String session, String body) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/json").header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-06-18").POST(HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        if (origin != null) {
            request.header("Origin", origin);
        }
        if (session != null) {
            request.header("Mcp-Session-Id", session);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** JSON か、イベントの流れ (data: の行) の中の答え。読めなければ空。 */
    private static JsonNode message(String body) {
        for (String text : body.strip().startsWith("{") ? List.of(body) : body.lines()
                .filter(l -> l.startsWith("data:")).map(l -> l.substring(5)).toList()) {
            try {
                JsonNode node = JSON.readTree(text);
                if (node.has("result") || node.has("error")) {
                    return node;
                }
            } catch (JsonProcessingException e) {
                // 次の行を読む
            }
        }
        return JSON.createObjectNode();
    }
}
