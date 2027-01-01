package io.quarkusdroneshop.yata.infrastructure.data;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkusdroneshop.yata.domain.permission.Matrix;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/** 確定した権限の表。対象ごとに、バージョンを足して残す。 */
public final class Permissions {

    private Permissions() {}

    public static String key(String target) {
        return "permissions:" + target;
    }

    /** 保存したバージョンの一覧 (古い順)。 */
    public static JsonNode versions(Db db, String target) {
        Map<String, Object> row = db.first("SELECT value FROM setting WHERE key = ?", key(target));
        try {
            return row == null ? Db.JSON.createArrayNode() : Db.JSON.readTree((String) row.get("value"));
        } catch (IOException e) {
            throw new IllegalStateException("権限の表を読めません", e);
        }
    }

    /** 確定したバージョンがあれば、Postgres の試験の表を置き換える。バージョンがなければ、設定のまま。 */
    public static void apply(Db db, String target, JsonNode config) {
        if (!(config.get("postgres") instanceof ObjectNode postgres)) {
            return;
        }
        JsonNode versions = versions(db, target);
        if (versions.isEmpty()) {
            return;
        }
        Matrix matrix = Db.JSON.convertValue(versions.get(versions.size() - 1).get("matrix"), Matrix.class);
        JsonNode latest = versions.get(versions.size() - 1);
        postgres.put("basis", "権限の表 バージョン " + versions.size() + "、確定 " + latest.path("by").asText() + " "
                + latest.path("at").asText());
        // 列と行の指定は、設定にあるものを引き継ぐ
        Map<String, JsonNode> configured = new HashMap<>();
        postgres.path("tables").forEach(t -> configured.put(t.path("name").asText(), t));
        var tables = postgres.putArray("tables");
        var patterns = postgres.putArray("patterns");
        matrix.decided().forEach(a -> {
            // * を含む行は名前の型。診断の時に、当てはまる表に使う
            var t = (a.table().contains("*") ? patterns : tables).addObject().put("name", a.table()).put("pii", a.pii());
            for (String key : new String[] {"columns", "rowLimited"}) {
                if (configured.containsKey(a.table()) && configured.get(a.table()).has(key)) {
                    t.set(key, configured.get(a.table()).get(key));
                }
            }
            a.read().forEach(t.putArray("read")::add);
            a.write().forEach(t.putArray("write")::add);
        });
        var undecided = postgres.putArray("undecided");
        matrix.undecided().stream().filter(n -> !n.contains("*")).forEach(undecided::add);
    }
}
