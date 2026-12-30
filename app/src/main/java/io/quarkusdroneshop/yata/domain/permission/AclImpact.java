package io.quarkusdroneshop.yata.domain.permission;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * トピックの ACL を変えたら、誰が何を読み書きできるようになるか、できなくなるか。クラスタは変えない。
 * グループの ACL、super.users、ACL がない場合の設定は考えない。
 */
public final class AclImpact {

    public record Acl(String principal, String permission, String operation, String name, String pattern) {}

    public record Change(boolean add, Acl acl) {}

    public record Effect(boolean gained, String principal, String topic, String operation) {}

    private AclImpact() {}

    /** 1行は「+ allow User:app read orders*」。先頭の + は追加、- は削除。名前の末尾の * は前方一致。 */
    public static List<Change> parse(String text) {
        List<Change> changes = new ArrayList<>();
        for (String line : text == null ? new String[0] : text.strip().split("\\R")) {
            if (line.isBlank()) {
                continue;
            }
            String[] p = line.strip().split("\\s+");
            if (changes.size() >= 100 || p.length != 5 || !p[0].matches("[+-]") || !p[1].matches("(?i)allow|deny")
                    || !p[2].startsWith("User:") || !p[3].matches("(?i)read|write|all")
                    || !p[4].matches("[A-Za-z0-9._-]*\\*?")) {
                throw new IllegalArgumentException("変更の行が読めません: " + line);
            }
            boolean prefix = p[4].endsWith("*") && p[4].length() > 1;
            changes.add(new Change(p[0].equals("+"), new Acl(p[2], p[1].toUpperCase(), p[3].toUpperCase(),
                    prefix ? p[4].substring(0, p[4].length() - 1) : p[4], prefix ? "PREFIXED" : "LITERAL")));
        }
        return changes;
    }

    public static List<Effect> effects(List<String> topics, List<Acl> current, List<Change> changes) {
        List<Acl> after = new ArrayList<>(current);
        changes.forEach(c -> {
            after.remove(c.acl());
            if (c.add()) {
                after.add(c.acl());
            }
        });
        Set<String> principals = new LinkedHashSet<>();
        Set<String> names = new LinkedHashSet<>(topics);
        current.forEach(a -> principals.add(a.principal()));
        changes.forEach(c -> {
            principals.add(c.acl().principal());
            if (c.acl().pattern().equals("LITERAL") && !c.acl().name().equals("*")) {
                names.add(c.acl().name());
            }
        });
        List<Effect> effects = new ArrayList<>();
        for (String principal : principals) {
            for (String topic : names) {
                for (String operation : List.of("READ", "WRITE")) {
                    boolean before = allowed(current, principal, topic, operation);
                    if (before != allowed(after, principal, topic, operation)) {
                        effects.add(new Effect(!before, principal, topic, operation));
                    }
                }
            }
        }
        return effects;
    }

    private static boolean allowed(List<Acl> acls, String principal, String topic, String operation) {
        var matching = acls.stream().filter(a -> (a.principal().equals(principal) || a.principal().equals("User:*"))
                && (a.operation().equals(operation) || a.operation().equals("ALL"))
                && (a.pattern().equals("PREFIXED") ? topic.startsWith(a.name())
                        : a.name().equals("*") || a.name().equals(topic))).toList();
        return matching.stream().noneMatch(a -> a.permission().equals("DENY"))
                && matching.stream().anyMatch(a -> a.permission().equals("ALLOW"));
    }
}
