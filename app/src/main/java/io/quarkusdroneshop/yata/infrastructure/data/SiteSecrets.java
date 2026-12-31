package io.quarkusdroneshop.yata.infrastructure.data;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.BadRequestException;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * サイトごとに使える秘密の値の名前。管理者が割り当てた名前だけを、設定に指定できる。
 * ほかのサイトの秘密を、自分の宛先へ送らせないようにするため。
 */
@ApplicationScoped
public class SiteSecrets {

    public static final String PREFIX = "sitesecrets:";

    private final Db db;

    SiteSecrets(Db db) {
        this.db = db;
    }

    /** 設定や試験の内容に出てくる、秘密の値の名前。 */
    public static Set<String> names(JsonNode node) {
        Set<String> found = new TreeSet<>();
        collect(node, found);
        return found;
    }

    private static void collect(JsonNode node, Set<String> found) {
        if (node.isTextual() && node.asText().startsWith("YATA_SECRET_")) {
            found.add(node.asText());
        }
        node.forEach(child -> collect(child, found));
    }

    public Set<String> allowed(String site) {
        Map<String, Object> row = db.first("SELECT value FROM setting WHERE key = ?", PREFIX + site);
        Set<String> names = new TreeSet<>();
        if (row != null) {
            try {
                Db.JSON.readTree((String) row.get("value")).forEach(n -> names.add(n.asText()));
            } catch (JsonProcessingException e) {
                throw new IllegalStateException(e);
            }
        }
        return names;
    }

    public void save(String site, Set<String> names) {
        db.update("INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                PREFIX + site, Db.JSON.valueToTree(names).toString());
    }

    public void check(String site, JsonNode config) {
        Set<String> missing = names(config);
        missing.removeAll(allowed(site));
        if (!missing.isEmpty()) {
            throw new BadRequestException("このサイトで使えない秘密の値の名前です: " + String.join(", ", missing)
                    + "。管理者が「担当サイト」で割り当てます");
        }
    }
}
