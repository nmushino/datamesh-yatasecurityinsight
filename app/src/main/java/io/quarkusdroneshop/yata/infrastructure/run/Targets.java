package io.quarkusdroneshop.yata.infrastructure.run;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.engine.IcebergScan;
import io.quarkusdroneshop.yata.infrastructure.engine.McpScan;
import io.quarkusdroneshop.yata.infrastructure.engine.PostgresScan;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 画面から登録する対象の確認。登録する人が、Yata の秘密の値やサーバーのファイルを読めないようにする。
 * 環境変数は YATA_SECRET_ で始まるものだけ、ファイルは管理者が置いたフォルダーの中の名前だけ。
 */
public final class Targets {

    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9-]{0,62}");
    private static final Pattern SECRET = Pattern.compile("YATA_SECRET_[A-Z0-9_]{1,80}");
    private static final Pattern FILE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,100}");
    private static final Pattern IMAGE = Pattern.compile("[a-z0-9][A-Za-z0-9._:/@-]{0,300}");

    private Targets() {}

    public static String name(String value) {
        require(value != null && NAME.matcher(value).matches(), "名前は英小文字、数字、- で指定します");
        return value;
    }

    public static String fileName(String value) {
        require(value != null && FILE.matcher(value).matches(), "ファイル名が不正です");
        return value;
    }

    public static void validate(JsonNode config) {
        require(config != null && config.isObject() && !config.isEmpty(), "画面、イメージ、Kafka、MCP、Postgres、Iceberg のどれかを指定します");
        config.fieldNames().forEachRemaining(n -> require(Set.of("web", "image", "kafka", "mcp", "postgres", "iceberg", "repo").contains(n),
                "知らない項目です: " + n));
        if (config.has("web")) {
            web(config.get("web"));
        }
        if (config.has("image")) {
            require(IMAGE.matcher(config.get("image").path("ref").asText()).matches(), "イメージの指定が不正です");
            if (config.get("image").hasNonNull("publicKey")) {
                fileName(config.get("image").get("publicKey").asText());
            }
        }
        if (config.has("mcp")) {
            URI base = url(config.get("mcp").path("baseUrl").asText());
            require(base.getPath().isEmpty() && base.getQuery() == null, "URL はパスなしで指定します");
            McpScan.validate(Db.JSON.convertValue(config.get("mcp"), McpScan.Config.class));
        }
        if (config.has("postgres")) {
            PostgresScan.validate(Db.JSON.convertValue(config.get("postgres"), PostgresScan.Config.class));
        }
        if (config.has("iceberg")) {
            url(config.get("iceberg").path("baseUrl").asText());
            IcebergScan.validate(Db.JSON.convertValue(config.get("iceberg"), IcebergScan.Config.class));
        }
        if (config.has("repo")) {
            URI url = URI.create(config.get("repo").path("url").asText());
            require("https".equals(url.getScheme()) && url.getHost() != null && url.getUserInfo() == null
                    && url.getQuery() == null, "リポジトリは https の URL で指定します (利用者名やトークンは入れません)");
            String env = config.get("repo").path("tokenEnv").asText("");
            require(env.isEmpty() || SECRET.matcher(env).matches(), "トークンは YATA_SECRET_ で始まる環境変数の名前で指定します");
        }
        if (config.has("kafka")) {
            fileName(config.get("kafka").path("configFile").asText());
        }
    }

    private static void web(JsonNode web) {
        URI base = url(web.path("baseUrl").asText());
        require(base.getPath().isEmpty() && base.getQuery() == null, "URL はパスなしで指定します");
        web.path("screens").forEach(s -> require(s.asText().startsWith("/"), "画面は / で始まるパスで指定します"));
        web.path("excludes").forEach(e -> {
            require(!e.path("reason").asText().isBlank(), "除外には理由が必要です");
            Pattern.compile(e.path("pattern").asText());
        });
        int minutes = web.path("maxMinutes").asInt(5);
        require(minutes >= 1 && minutes <= 60, "時間は1分から60分です");
        if (web.hasNonNull("login")) {
            JsonNode login = web.get("login");
            URI page = url(login.path("pageUrl").asText());
            require(page.getHost().equalsIgnoreCase(base.getHost()) && page.getPort() == base.getPort(),
                    "ログインの画面は、対象と同じサイトを指定します");
            for (String field : new String[] {"usernameEnv", "passwordEnv"}) {
                require(SECRET.matcher(login.path(field).asText()).matches(),
                        "利用者名とパスワードは、YATA_SECRET_ で始まる環境変数の名前で指定します");
            }
            require(!login.hasNonNull("totpEnv") || SECRET.matcher(login.path("totpEnv").asText()).matches(),
                    "ワンタイムパスワードの秘密の値は、YATA_SECRET_ で始まる環境変数の名前で指定します");
            require(!login.path("loggedInText").asText().isBlank(), "ログイン後にだけ出る文字が必要です");
        }
    }

    /** クラウドのメタデータなど、リンクローカルの宛先は登録できない。 */
    private static URI url(String text) {
        URI url = URI.create(text);
        require(("http".equals(url.getScheme()) || "https".equals(url.getScheme())) && url.getHost() != null
                && url.getUserInfo() == null, "URL が不正です");
        try {
            for (InetAddress address : InetAddress.getAllByName(url.getHost())) {
                require(!address.isLinkLocalAddress() && !address.isAnyLocalAddress(), "この宛先は指定できません");
            }
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("ホスト名が見つかりません: " + url.getHost());
        }
        return url;
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }
}
