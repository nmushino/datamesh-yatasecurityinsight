package io.quarkusdroneshop.yata.infrastructure.web;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.engine.IcebergScan;
import io.quarkusdroneshop.yata.infrastructure.engine.PostgresScan;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** 診断の前の接続の確認。秘密の値は出さず、環境変数の有無と所有の確認だけを返す。管理者だけ。 */
@Path("/api/targets/{name}/check")
public class CheckApi {

    public record Item(String item, boolean ok, String message) {}

    private final Db db;
    private final Caller caller;

    CheckApi(Db db, Caller caller) {
        this.db = db;
        this.caller = caller;
    }

    @POST
    public List<Item> check(@PathParam("name") String name) throws InterruptedException {
        caller.admin();
        Map<String, Object> target = caller.target(name);
        if (!"ACTIVE".equals(target.get("status")) || db.stopped()) {
            throw new BadRequestException("接続の確認は、承認された対象だけで、緊急停止中でないときに使えます");
        }
        JsonNode config = Db.tree(target.get("config"));
        String token = (String) target.get("ownership_token");
        List<Item> items = new ArrayList<>();
        Set<String> names = new TreeSet<>();
        secrets(config, names);
        for (String env : names) {
            boolean set = System.getenv(env) != null;
            items.add(new Item(env, set, set ? "設定されています" : "環境変数がありません"));
        }
        for (String kind : List.of("web", "mcp")) {
            if (config.has(kind)) {
                items.add(marker(kind, config.path(kind).path("baseUrl").asText(), token));
            }
        }
        if (config.has("postgres")) {
            try {
                int count = PostgresScan.tables(Db.JSON.convertValue(config.get("postgres"), PostgresScan.Config.class),
                        token, System::getenv).size();
                items.add(new Item("postgres", true, "接続と所有の確認ができました (表 " + count + ")"));
            } catch (SQLException e) {
                items.add(new Item("postgres", false, "接続できません (" + e.getSQLState() + ")"));
            } catch (IllegalArgumentException e) {
                items.add(new Item("postgres", false, e.getMessage()));
            }
        }
        if (config.has("iceberg")) {
            try {
                IcebergScan.check(Db.JSON.convertValue(config.get("iceberg"), IcebergScan.Config.class), token,
                        System::getenv);
                items.add(new Item("iceberg", true, "接続と所有の確認ができました"));
            } catch (IOException e) {
                items.add(new Item("iceberg", false, "接続できません"));
            } catch (IllegalArgumentException e) {
                items.add(new Item("iceberg", false, e.getMessage()));
            }
        }
        db.audit(caller.name(), "接続の確認", name, items.stream().allMatch(Item::ok) ? "問題なし" : "問題あり");
        return items;
    }

    /** キーが Env で終わる値は、秘密の環境変数の名前。 */
    private static void secrets(JsonNode node, Set<String> names) {
        node.fields().forEachRemaining(e -> {
            if (e.getKey().endsWith("Env") && e.getValue().asText().startsWith("YATA_SECRET_")) {
                names.add(e.getValue().asText());
            }
        });
        node.forEach(child -> secrets(child, names));
    }

    private static Item marker(String kind, String baseUrl, String token) throws InterruptedException {
        try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(Duration.ofSeconds(5)).build()) {
            var request = HttpRequest.newBuilder(URI.create(baseUrl).resolve("/.well-known/yata-scan-allowed"))
                    .timeout(Duration.ofSeconds(10)).build();
            var response = client.send(request, HttpResponse.BodyHandlers.ofString());
            boolean ok = response.statusCode() == 200 && response.body().strip().equals(token);
            return new Item(kind, ok, ok ? "接続と所有の確認ができました"
                    : "所有確認の値がありません (状態 " + response.statusCode() + ")");
        } catch (IOException | IllegalArgumentException e) {
            return new Item(kind, false, "接続できません");
        }
    }
}
