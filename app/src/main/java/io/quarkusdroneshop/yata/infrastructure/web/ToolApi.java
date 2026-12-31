package io.quarkusdroneshop.yata.infrastructure.web;

import jakarta.ws.rs.DELETE;
import io.quarkusdroneshop.yata.infrastructure.engine.IcebergScan;
import io.quarkusdroneshop.yata.domain.permission.TopicMatrix;
import io.quarkusdroneshop.yata.domain.permission.Definition;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.domain.permission.AclImpact;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.engine.KafkaProbe;
import io.quarkusdroneshop.yata.infrastructure.engine.Revocation;
import io.quarkusdroneshop.yata.infrastructure.run.Targets;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/** ACL の影響の事前確認、データの経路、権限を止めた後の確認。どれも対象を変えない。 */
@Path("/api")
public class ToolApi {

    public record Changes(String changes) {}

    public record Place(String target, String resource) {}

    public record DataPath(String name, List<Place> places) {}

    public record Check(String role) {}

    private final Db db;
    private final Caller caller;

    @ConfigProperty(name = "yata.files-dir")
    String filesDir;

    @ConfigProperty(name = "yata.kafka.classpath")
    String kafkaClasspath;

    ToolApi(Db db, Caller caller) {
        this.db = db;
        this.caller = caller;
    }

    private Map<String, Object> verification(String name) {
        caller.admin();
        Map<String, Object> target = caller.target(name);
        if (!"検証".equals(target.get("environment")) || !"ACTIVE".equals(target.get("status")) || db.stopped()) {
            throw new BadRequestException("承認された検証環境の対象だけで、緊急停止中でないときに使えます");
        }
        return target;
    }

    @POST
    @Path("/targets/{name}/acl-impact")
    public List<AclImpact.Effect> aclImpact(@PathParam("name") String name, Changes body) throws IOException {
        JsonNode kafka = Db.tree(verification(name).get("config")).get("kafka");
        if (kafka == null) {
            throw new BadRequestException("Kafka の対象ではありません");
        }
        var changes = AclImpact.parse(body.changes());
        JsonNode dump;
        try {
            dump = Db.JSON.readTree(KafkaProbe.acls(kafkaClasspath, java.nio.file.Path.of(filesDir)
                    .resolve(Targets.fileName(kafka.path("configFile").asText())).toAbsolutePath()));
        } catch (IOException e) {
            throw new BadRequestException("ACL を読めません。設定ファイル、環境変数、接続先を確かめてください");
        }
        List<String> topics = new ArrayList<>();
        dump.path("topics").forEach(t -> topics.add(t.asText()));
        List<AclImpact.Acl> acls = Db.JSON.convertValue(dump.path("acls"), new TypeReference<>() {});
        return AclImpact.effects(topics, acls, changes);
    }

    public record Expectation(String content) {}

    /** クラスタのトピックの名前と、保存した定義のトピック。 */
    @GET
    @Path("/targets/{name}/kafka-expectation")
    public Map<String, Object> expectation(@PathParam("name") String name) {
        caller.admin();
        verification(name);
        var row = db.first("SELECT value FROM setting WHERE key = ?", "kafkaexpect:" + name);
        List<String> defined = new ArrayList<>();
        Object definition = null;
        if (row != null) {
            try {
                var saved = Db.JSON.readTree((String) row.get("value"));
                definition = Db.JSON.convertValue(saved, Map.class);
                saved.path("assets").forEach(a -> defined.add(a.path("name").asText()));
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("defined", defined);
        out.put("definition", definition);
        return out;
    }

    @GET
    @Path("/targets/{name}/kafka-topics")
    public List<String> topics(@PathParam("name") String name) {
        caller.admin();
        List<String> topics = new ArrayList<>();
        dump(name).path("topics").forEach(t -> {
            if (!t.asText().startsWith("__")) {
                topics.add(t.asText());
            }
        });
        return topics;
    }

    @jakarta.inject.Inject
    io.quarkusdroneshop.yata.infrastructure.data.Holds holds;

    /** 読んでよい人の定義 (YAML)。次の診断から、ACL と突き合わせる。 */
    @PUT
    @Path("/targets/{name}/kafka-expectation")
    public void saveExpectation(@PathParam("name") String name, Expectation body) {
        caller.admin();
        verification(name);
        if (body == null || body.content() == null || body.content().length() > 200_000) {
            throw new BadRequestException("定義のファイル (200KB まで) が必要です");
        }
        Definition definition;
        try {
            definition = YAML.readValue(body.content(), Definition.class);
            TopicMatrix.compare(List.of(), List.of(), definition);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new BadRequestException("定義を読めません (項目は principals と assets の name、readers、writers です)");
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(e.getMessage());
        }
        holds.save(name, "kafkaexpect:" + name, Db.JSON.valueToTree(definition).toString());
        db.audit(caller.name(), "Kafka の定義の取り込み", name, definition.assets().size() + " トピック");
    }

    @DELETE
    @Path("/targets/{name}/kafka-expectation")
    public void removeExpectation(@PathParam("name") String name) {
        caller.admin();
        verification(name);
        holds.checkRemovable(name);
        db.update("DELETE FROM setting WHERE key = ?", "kafkaexpect:" + name);
        // 残すと「未確認」のままになる。過去の診断のレポートは残る
        db.update("DELETE FROM fix_notice WHERE target = ? AND engine = 'kafka-matrix'", name);
        db.update("DELETE FROM finding WHERE target = ? AND engine = 'kafka-matrix'", name);
        db.audit(caller.name(), "Kafka の定義の取り消し", name, null);
    }

    /** Iceberg のカタログの表の名前。 */
    @GET
    @Path("/targets/{name}/iceberg-tables")
    public List<String> icebergTables(@PathParam("name") String name) {
        caller.admin();
        var target = verification(name);
        JsonNode iceberg = Db.tree(target.get("config")).get("iceberg");
        if (iceberg == null) {
            throw new BadRequestException("Iceberg の対象ではありません");
        }
        try {
            return IcebergScan.tables(Db.JSON.convertValue(iceberg, IcebergScan.Config.class),
                    (String) target.get("ownership_token"), System::getenv);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BadRequestException("中断しました");
        } catch (IOException | IllegalArgumentException e) {
            throw new BadRequestException("表を読み込めません: " + e.getMessage());
        }
    }

    private JsonNode dump(String name) {
        JsonNode kafka = Db.tree(verification(name).get("config")).get("kafka");
        if (kafka == null) {
            throw new BadRequestException("Kafka の対象ではありません");
        }
        try {
            return Db.JSON.readTree(KafkaProbe.acls(kafkaClasspath, java.nio.file.Path.of(filesDir)
                    .resolve(Targets.fileName(kafka.path("configFile").asText())).toAbsolutePath()));
        } catch (IOException e) {
            throw new BadRequestException("ACL を読めません。設定ファイル、環境変数、接続先を確かめてください");
        }
    }

    private static final com.fasterxml.jackson.dataformat.yaml.YAMLMapper YAML =
            new com.fasterxml.jackson.dataformat.yaml.YAMLMapper();

    /** データの定義と、それぞれの場所の直近の到達の結果。見られる対象の分だけ返す。 */
    @GET
    @Path("/datapaths")
    public Map<String, Object> paths() throws IOException {
        Map<String, Object> row = db.first("SELECT value FROM setting WHERE key = 'datapaths'");
        List<DataPath> paths = row == null ? List.of()
                : Db.JSON.readValue((String) row.get("value"), new TypeReference<>() {});
        Map<String, List<Object>> reach = new LinkedHashMap<>();
        for (DataPath path : paths) {
            for (Place place : path.places()) {
                Map<String, Object> target = db.first("SELECT site FROM target WHERE name = ?", place.target());
                if (reach.containsKey(place.target()) || target == null
                        || !caller.access().sees((String) target.get("site"))) {
                    continue;
                }
                List<Object> cells = new ArrayList<>();
                Map<String, Object> run = db.first("SELECT results FROM run WHERE target = ? ORDER BY id DESC LIMIT 1",
                        place.target());
                if (run != null) {
                    Db.tree(run.get("results")).forEach(r -> r.path("reach")
                            .forEach(c -> cells.add(Db.JSON.convertValue(c, Map.class))));
                }
                reach.put(place.target(), cells);
            }
        }
        List<DataPath> visible = paths.stream()
                .filter(p -> p.places().stream().allMatch(x -> reach.containsKey(x.target()))).toList();
        return Map.of("paths", visible, "reach", reach, "admin", caller.access().admin());
    }

    @PUT
    @Path("/datapaths")
    public void save(List<DataPath> paths) {
        caller.admin();
        if (paths == null || paths.size() > 50 || paths.stream().anyMatch(p -> p.name() == null || p.name().isBlank()
                || p.places() == null || p.places().isEmpty() || p.places().size() > 20
                || p.places().stream().anyMatch(x -> x.target() == null || x.resource() == null))) {
            throw new BadRequestException("データの定義が不正です (50件、場所は1件につき20まで)");
        }
        db.update("INSERT INTO setting (key, value) VALUES ('datapaths', ?) ON CONFLICT (key) DO UPDATE SET "
                + "value = excluded.value", Db.JSON.valueToTree(paths).toString());
        db.audit(caller.name(), "データの経路の定義", "-", paths.size() + " 件");
    }

    /** 止めた利用者が、いま読めるかを1回だけ確かめる。止める操作は人が行う。 */
    @POST
    @Path("/targets/{name}/revocation")
    public Map<String, Object> revocation(@PathParam("name") String name, Check body) throws InterruptedException {
        Map<String, Object> target = verification(name);
        JsonNode config = Db.tree(target.get("config"));
        return Map.of("state", Revocation.check(config, body.role(), (String) target.get("ownership_token"),
                System::getenv));
    }
}
