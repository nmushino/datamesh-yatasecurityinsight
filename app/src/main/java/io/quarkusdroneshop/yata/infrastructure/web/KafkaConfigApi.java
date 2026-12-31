package io.quarkusdroneshop.yata.infrastructure.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Set;
import java.util.regex.Pattern;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/**
 * 画面で作った Kafka の試験の設定を、サーバーのフォルダーに置く。
 * 鍵とパスワードは受け付けない。秘密の値は環境変数の名前、鍵はファイル名だけを書ける。
 */
@Path("/api/admin/kafka-config")
public class KafkaConfigApi {

    /** 接続の設定に書ける項目。クラス名を指定する項目などは受け付けない。 */
    private static final Set<String> PROPERTIES = Set.of("security.protocol", "sasl.mechanism", "sasl.jaas.config",
            "ssl.keystore.location", "ssl.keystore.password", "ssl.truststore.location", "ssl.truststore.password");
    private static final String ENV = "\\$\\{env:YATA_SECRET_[A-Z0-9_]+}";
    private static final Pattern SCRAM = Pattern.compile("org\\.apache\\.kafka\\.common\\.security\\.scram\\."
            + "ScramLoginModule required username=\"[^\"\\\\\\n$]*\" password=\"" + ENV + "\";");

    private final Db db;
    private final Caller caller;

    @ConfigProperty(name = "yata.files-dir")
    String filesDir;

    @ConfigProperty(name = "yata.mode")
    String mode;

    KafkaConfigApi(Db db, Caller caller) {
        this.db = db;
        this.caller = caller;
    }

    @PUT
    @Path("/{name}")
    public void save(@PathParam("name") String name, java.util.Map<String, Object> body) throws IOException {
        caller.freshAdmin();
        ObjectNode config = body == null ? null : Db.JSON.valueToTree(body);
        if (!name.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,60}\\.json")) {
            throw new BadRequestException("ファイル名は、英数字と ._- で、.json で終わります");
        }
        if (config == null || !config.path("topics").isArray() || !config.path("methods").isArray()) {
            throw new BadRequestException("Kafka の試験の設定ではありません");
        }
        check("", config);
        config.put("mode", mode);
        java.nio.file.Path file = java.nio.file.Path.of(filesDir).resolve(name);
        // 管理者がサーバーに置いたファイルは、画面から上書きしない
        if (Files.exists(file) && db.first("SELECT 1 AS x FROM setting WHERE key = ?", "kafkafile:" + name) == null) {
            throw new BadRequestException("同じ名前のファイルがサーバーにあります。別の名前にしてください");
        }
        Files.createDirectories(file.getParent());
        Files.writeString(file, config.toPrettyString());
        db.update("INSERT INTO setting (key, value) VALUES (?, 'screen') ON CONFLICT (key) DO NOTHING",
                "kafkafile:" + name);
        db.audit(caller.name(), "Kafka の試験の設定の保存", name, null);
    }

    static void check(String key, JsonNode node) {
        if (node.isObject()) {
            if (key.equals("properties")) {
                node.fieldNames().forEachRemaining(p -> require(PROPERTIES.contains(p), "使えない項目です: " + p));
            }
            node.properties().forEach(e -> check(e.getKey(), e.getValue()));
        } else if (node.isArray()) {
            node.forEach(child -> check(key, child));
        } else if (node.isTextual()) {
            String value = node.asText();
            if (key.equals("sasl.jaas.config")) {
                require(SCRAM.matcher(value).matches(), "sasl.jaas.config の形が違います");
            } else if (key.endsWith("password")) {
                require(value.matches(ENV), "パスワードは環境変数の名前で指定します");
            } else if (key.endsWith("location") || key.equals("incompatibleSchemaFile")) {
                require(value.matches("\\$\\{dir}/[A-Za-z0-9._/-]+") && !value.contains(".."), "ファイルの指定が不正です");
            } else {
                require(!value.contains("${"), "この項目では置き換えを使えません: " + key);
            }
        }
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new BadRequestException(message);
        }
    }
}
