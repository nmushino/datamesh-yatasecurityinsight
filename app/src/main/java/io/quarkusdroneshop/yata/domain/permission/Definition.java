package io.quarkusdroneshop.yata.domain.permission;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * 組織で決めた「読んでよい人」の定義。権限の表の下書きを作るためのもので、承認するまで判定には使わない。
 *
 * @param principals 定義の中の名前 (チーム、サービス) と、対象の役割の対応
 */
public record Definition(Map<String, String> principals, List<Asset> assets) {

    /** @param readers 指定がなければ未定。空なら、誰も読んではいけない */
    public record Asset(String name, Boolean pii, List<String> readers, List<String> writers) {}

    /** @param unmapped 役割に対応が付かなかった名前。その表は未定にする */
    public record Merged(Matrix matrix, List<String> unmapped) {}

    public record Change(String table, String text) {}

    public Definition {
        principals = principals == null ? Map.of() : principals;
        assets = assets == null ? List.of() : assets;
    }

    /**
     * 確定した表に、定義を重ねる。定義にない表は、今の指定のまま残す。
     *
     * @param current    確定したバージョン。なければ null
     * @param roles      対象の役割
     * @param configured 登録した設定の表。バージョンがなく、定義にもない表は未定にする
     */
    public Merged merge(Matrix current, List<String> roles, List<String> configured) {
        Map<String, Matrix.Level> bases = new LinkedHashMap<>();
        roles.forEach(r -> bases.put(r, Matrix.Level.NONE));
        Map<String, Matrix.Row> rows = new LinkedHashMap<>();
        if (current != null) {
            current.roles().stream().filter(r -> bases.containsKey(r.name())).forEach(r -> bases.put(r.name(), r.base()));
            current.rows().forEach(r -> rows.put(r.name(), r));
        } else {
            configured.forEach(n -> rows.put(n, new Matrix.Row(n, false, true, Map.of())));
        }
        Set<String> unmapped = new TreeSet<>();
        Set<String> seen = new TreeSet<>();
        for (Asset asset : assets) {
            require(asset.name() != null && seen.add(asset.name()), "表の名前がないか、重なっています: " + asset.name());
            Matrix.Row before = rows.get(asset.name());
            boolean pii = asset.pii() != null ? asset.pii() : before != null && before.pii();
            Set<String> read = asset.readers() == null ? null : resolve(asset.readers(), roles, unmapped);
            Set<String> write = asset.writers() == null ? Set.of() : resolve(asset.writers(), roles, unmapped);
            if (read == null || write == null) {
                rows.put(asset.name(), new Matrix.Row(asset.name(), pii, true, Map.of()));
                continue;
            }
            require(read.containsAll(write), "書いてよい相手は、読んでよい相手にも入れてください: " + asset.name());
            Map<String, Matrix.Level> perms = new LinkedHashMap<>();
            Matrix.Row plain = new Matrix.Row(asset.name(), pii, false, Map.of());
            Matrix matrix = new Matrix(List.of(), List.of());
            for (String role : roles) {
                Matrix.Level base = matrix.level(plain, new Matrix.Role(role, bases.get(role)));
                Matrix.Level level = write.contains(role) ? (base.writes() ? base : Matrix.Level.READ_WRITE)
                        : read.contains(role) ? Matrix.Level.READ : Matrix.Level.NONE;
                if (level != base) {
                    perms.put(role, level);
                }
            }
            rows.put(asset.name(), new Matrix.Row(asset.name(), pii, false, perms));
        }
        List<Matrix.Role> out = roles.stream().map(r -> new Matrix.Role(r, bases.get(r))).toList();
        return new Merged(new Matrix(out, List.copyOf(rows.values())), List.copyOf(unmapped));
    }

    /** 対応が付かない名前があれば null。一部だけで決めると、読めてよい相手が欠ける。 */
    private Set<String> resolve(List<String> names, List<String> roles, Set<String> unmapped) {
        Set<String> result = new TreeSet<>();
        boolean complete = true;
        for (String name : names) {
            String role = principals.getOrDefault(name, name);
            if (roles.contains(role)) {
                result.add(role);
            } else {
                unmapped.add(name);
                complete = false;
            }
        }
        return complete ? result : null;
    }

    /** 今の期待値と、下書きの違い。 */
    public static List<Change> changes(List<Matrix.Access> before, Matrix after) {
        Map<String, Matrix.Access> old = new LinkedHashMap<>();
        before.forEach(a -> old.put(a.table(), a));
        List<Change> out = new ArrayList<>();
        for (Matrix.Access now : after.decided()) {
            Matrix.Access was = old.remove(now.table());
            if (was == null) {
                out.add(new Change(now.table(), "新しく決める: 読める " + names(now.read()) + " / 書ける " + names(now.write())));
                continue;
            }
            diff(out, now.table(), "読める", was.read(), now.read());
            diff(out, now.table(), "書ける", was.write(), now.write());
            if (was.pii() != now.pii()) {
                out.add(new Change(now.table(), now.pii() ? "個人情報にする" : "個人情報を外す"));
            }
        }
        for (String table : after.undecided()) {
            if (old.remove(table) != null) {
                out.add(new Change(table, "未定にする (調べなくなります)"));
            }
        }
        old.keySet().forEach(t -> out.add(new Change(t, "表から消える")));
        return out;
    }

    private static void diff(List<Change> out, String table, String verb, List<String> was, List<String> now) {
        now.stream().filter(r -> !was.contains(r)).forEach(r -> out.add(new Change(table, r + " が" + verb + "ようになる")));
        was.stream().filter(r -> !now.contains(r)).forEach(r -> out.add(new Change(table, r + " が" + verb + "対象から外れる")));
    }

    private static String names(List<String> roles) {
        return roles.isEmpty() ? "なし" : String.join("、", roles);
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException(message);
        }
    }
}
