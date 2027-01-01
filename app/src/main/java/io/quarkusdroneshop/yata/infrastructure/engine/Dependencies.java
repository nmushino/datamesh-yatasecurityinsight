package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * Trivy のコンポーネントの一覧 (--list-all-pkgs) から、依存の関係を読む。
 * ロックファイル、pom.xml、SBOM は直接か間接かが分かる。OS のコンポーネントは、使っているコンポーネントだけが分かる。
 * イメージの中の jar には依存の情報がないので、何も足さない。
 */
final class Dependencies {

    private static final int SHOWN = 5;

    private final Map<String, JsonNode> packages = new HashMap<>();
    private final Map<String, List<String>> parents = new HashMap<>();
    private final Map<String, String> ids = new HashMap<>();

    private final boolean os;

    Dependencies(JsonNode result) {
        os = result.path("Class").asText().equals("os-pkgs");
        for (JsonNode p : result.path("Packages")) {
            String id = p.path("ID").asText("");
            if (id.isEmpty()) {
                continue;
            }
            packages.put(id, p);
            ids.put(p.path("Name").asText() + "\n" + version(p), id);
            for (JsonNode child : p.path("DependsOn")) {
                parents.computeIfAbsent(child.asText(), key -> new ArrayList<>()).add(id);
            }
        }
    }

    /** OS のコンポーネントのバージョンは、指摘では「エポック:バージョン-リリース」になる。 */
    private static String version(JsonNode p) {
        String version = p.path("Version").asText();
        if (p.hasNonNull("Release")) {
            version += "-" + p.path("Release").asText();
        }
        return p.path("Epoch").asInt() > 0 ? p.path("Epoch").asInt() + ":" + version : version;
    }

    /** 指摘のコンポーネントの relation (direct, indirect, os) と via (名前の並び) を evidence に足す。 */
    void describe(JsonNode vulnerability, Map<String, Object> evidence) {
        String id = vulnerability.path("PkgID").asText("");
        if (!packages.containsKey(id)) {
            id = ids.get(vulnerability.path("PkgName").asText() + "\n"
                    + vulnerability.path("InstalledVersion").asText());
        }
        JsonNode self = id == null ? null : packages.get(id);
        if (self == null) {
            return;
        }
        String relationship = self.path("Relationship").asText("");
        if (relationship.equals("direct")) {
            evidence.put("relation", "direct");
        } else if (relationship.equals("indirect")) {
            evidence.put("relation", "indirect");
            names(evidence, roots(id));
        } else if (os || parents.containsKey(id)) {
            evidence.put("relation", "os");
            var names = new TreeSet<String>();
            parents.getOrDefault(id, List.of()).forEach(parent -> names.add(packages.getOrDefault(parent, self).path("Name").asText()));
            names.remove(self.path("Name").asText());
            names(evidence, names);
        }
    }

    /** このコンポーネントを連れてきた、直接の依存の名前。循環があっても終わる。 */
    private TreeSet<String> roots(String id) {
        var found = new TreeSet<String>();
        var seen = new HashSet<String>();
        var queue = new ArrayDeque<String>(List.of(id));
        while (!queue.isEmpty()) {
            for (String parent : parents.getOrDefault(queue.poll(), List.of())) {
                JsonNode p = packages.get(parent);
                if (p == null || !seen.add(parent)) {
                    continue;
                }
                if (p.path("Relationship").asText().equals("direct")) {
                    found.add(p.path("Name").asText());
                } else {
                    queue.add(parent);
                }
            }
        }
        return found;
    }

    private static void names(Map<String, Object> evidence, TreeSet<String> names) {
        if (names.isEmpty()) {
            return;
        }
        String shown = String.join(", ", names.stream().limit(SHOWN).toList());
        evidence.put("via", names.size() > SHOWN ? shown + " ほか " + (names.size() - SHOWN) + "件" : shown);
    }
}
