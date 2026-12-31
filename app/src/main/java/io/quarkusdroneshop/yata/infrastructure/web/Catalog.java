package io.quarkusdroneshop.yata.infrastructure.web;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.domain.permission.Definition;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * OpenMetadata の表の一覧 (GET /api/v1/tables?fields=columns,tags,extension の応答) を読む。
 * 個人情報のタグと、カスタムプロパティ yataReaders、yataWriters だけを使う。
 */
final class Catalog {

    /** @param pii 個人情報のタグが付いた表。assets は、読んでよい人が書かれた表だけ */
    record Read(List<Definition.Asset> assets, Set<String> pii) {}

    private Catalog() {}

    /** @param known 対象に設定した表 (schema.table)。ほかの表は読み飛ばす */
    static Read read(JsonNode document, Set<String> known) {
        List<Definition.Asset> assets = new ArrayList<>();
        Set<String> pii = new TreeSet<>();
        Set<String> seen = new TreeSet<>();
        for (JsonNode table : document.path("data")) {
            String[] part = table.path("fullyQualifiedName").asText().split("\\.");
            if (part.length < 2) {
                continue;
            }
            String name = part[part.length - 2] + "." + part[part.length - 1];
            if (!known.contains(name)) {
                continue;
            }
            if (!seen.add(name)) {
                throw new IllegalArgumentException("同じ名前の表が2つあります。データベースを絞って取り出してください: " + name);
            }
            boolean personal = tagged(table);
            for (JsonNode column : table.path("columns")) {
                personal |= tagged(column);
            }
            if (personal) {
                pii.add(name);
            }
            List<String> readers = names(table.path("extension").path("yataReaders"));
            if (readers != null) {
                assets.add(new Definition.Asset(name, personal ? true : null, readers,
                        names(table.path("extension").path("yataWriters"))));
            }
        }
        return new Read(assets, pii);
    }

    private static boolean tagged(JsonNode node) {
        for (JsonNode tag : node.path("tags")) {
            String fqn = tag.path("tagFQN").asText();
            if (fqn.equals("PII.Sensitive") || fqn.startsWith("PersonalData.")) {
                return true;
            }
        }
        return false;
    }

    /** カンマ区切りの文字か配列。項目がなければ null。 */
    private static List<String> names(JsonNode value) {
        if (value.isMissingNode() || value.isNull()) {
            return null;
        }
        List<String> names = new ArrayList<>();
        if (value.isArray()) {
            value.forEach(v -> names.add(v.asText()));
        } else {
            for (String name : value.asText().split(",")) {
                if (!name.isBlank()) {
                    names.add(name.strip());
                }
            }
        }
        return names;
    }
}
