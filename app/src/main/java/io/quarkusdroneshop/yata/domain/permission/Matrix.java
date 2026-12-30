package io.quarkusdroneshop.yata.domain.permission;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** 権限の表。役割ごとの基本と、表ごとの指定から、読んでよい役割と書いてよい役割を決める。 */
public record Matrix(List<Role> roles, List<Row> rows) {

    public enum Level {
        ADMIN, READ_WRITE, READ, NONE;

        boolean reads() {
            return this != NONE;
        }

        boolean writes() {
            return this == ADMIN || this == READ_WRITE;
        }
    }

    public record Role(String name, Level base) {}

    /**
     * @param perms     基本と違う役割だけを指定する
     * @param undecided 未定。調べず、合格にもしない
     */
    public record Row(String name, boolean pii, boolean undecided, Map<String, Level> perms) {}

    public record Access(String table, boolean pii, List<String> read, List<String> write) {}

    public Matrix {
        roles = roles == null ? List.of() : List.copyOf(roles);
        rows = rows == null ? List.of() : List.copyOf(rows);
    }

    /** 対象に設定した役割と表の名前だけを受け付ける。 */
    public Matrix check(Set<String> known) {
        Set<String> names = new HashSet<>();
        for (Role r : roles) {
            require(known.contains(r.name()) && r.base() != null && names.add(r.name()), "役割の指定が不正です");
        }
        require(names.equals(known), "すべての役割の基本を選んでください");
        require(rows.size() <= 200, "表は200までです");
        Set<String> tables = new HashSet<>();
        for (Row row : rows) {
            require(row.name() != null && row.name().matches("[a-z_*][a-z0-9_*]{0,62}\\.[a-z_*][a-z0-9_*]{0,62}")
                    && tables.add(row.name()), "表の名前が不正か、重なっています: " + row.name());
            require(row.perms() == null || known.containsAll(row.perms().keySet()), "知らない役割があります: " + row.name());
        }
        return this;
    }

    /** 指定がなければ役割の基本。個人情報の表は、基本が「管理」の役割だけを初期値にする。 */
    public Level level(Row row, Role role) {
        Level chosen = row.perms() == null ? null : row.perms().get(role.name());
        if (chosen != null) {
            return chosen;
        }
        return row.pii() && role.base() != Level.ADMIN ? Level.NONE : role.base();
    }

    public List<Access> decided() {
        List<Access> result = new ArrayList<>();
        for (Row row : rows) {
            if (!row.undecided()) {
                result.add(new Access(row.name(), row.pii(),
                        roles.stream().filter(r -> level(row, r).reads()).map(Role::name).toList(),
                        roles.stream().filter(r -> level(row, r).writes()).map(Role::name).toList()));
            }
        }
        return result;
    }

    public List<String> undecided() {
        return rows.stream().filter(Row::undecided).map(Row::name).toList();
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException(message);
        }
    }
}
