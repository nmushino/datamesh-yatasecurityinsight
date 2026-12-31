package io.quarkusdroneshop.yata.domain.permission;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * トピックの ACL と、読んでよい人の定義を突き合わせる。接続して読み書きはしない。
 * グループの ACL、super.users、ACL がない場合の設定は考えない。
 */
public final class TopicMatrix {

    /** @param extra true なら、定義にないのに許可がある。false なら、定義にあるのに許可がない */
    public record Gap(String principal, String topic, String operation, boolean extra) {}

    /** @param undefined 定義のないトピック。突き合わせていない */
    public record Result(List<Gap> gaps, List<String> defined, List<String> undefined) {}

    private TopicMatrix() {}

    public static Result compare(List<String> topics, List<AclImpact.Acl> acls, Definition definition) {
        Map<String, Definition.Asset> assets = new LinkedHashMap<>();
        for (var asset : definition.assets()) {
            require(asset.name() != null && asset.name().matches("[A-Za-z0-9._-]{1,249}")
                    && assets.put(asset.name(), asset) == null, "トピックの名前が不正か、重なっています: " + asset.name());
        }
        Set<String> known = new LinkedHashSet<>();
        acls.forEach(a -> known.add(a.principal()));
        assets.values().forEach(a -> {
            principals(definition, a.readers()).forEach(known::add);
            principals(definition, a.writers()).forEach(known::add);
        });
        List<Gap> gaps = new ArrayList<>();
        for (var asset : assets.values()) {
            // readers がなければ未定。突き合わせない
            if (asset.readers() == null) {
                continue;
            }
            var read = principals(definition, asset.readers());
            var write = principals(definition, asset.writers());
            for (String principal : known) {
                for (String operation : List.of("READ", "WRITE")) {
                    var expected = operation.equals("READ") ? read : write;
                    boolean actual = AclImpact.allowed(acls, principal, asset.name(), operation);
                    boolean wanted = expected.contains(principal) || expected.contains("User:*");
                    if (actual != wanted) {
                        gaps.add(new Gap(principal, asset.name(), operation, actual));
                    }
                }
            }
        }
        var defined = assets.values().stream().filter(a -> a.readers() != null).map(Definition.Asset::name).toList();
        var undefined = topics.stream().filter(t -> !t.startsWith("__") && !t.startsWith("_schemas")
                && !t.equals("yata.scan-allowed") && !defined.contains(t)).toList();
        return new Result(gaps, defined, undefined);
    }

    private static Set<String> principals(Definition definition, List<String> names) {
        Set<String> result = new LinkedHashSet<>();
        for (String name : names == null ? List.<String>of() : names) {
            String principal = definition.principals().getOrDefault(name, name);
            require(principal.startsWith("User:"), "利用者は User:名前 の形にするか、principals で対応を指定します: " + name);
            result.add(principal);
        }
        return result;
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException(message);
        }
    }
}
