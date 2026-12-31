package io.quarkusdroneshop.yata.infrastructure.data;

import jakarta.enterprise.context.ApplicationScoped;
import java.util.List;
import java.util.Map;

/**
 * 承認を必須にした対象では、定義と取り込みも、承認するまで使わない。
 * 承認待ちの内容は、使う時のキーを名前に含めて setting に置く。
 */
@ApplicationScoped
public class Holds {

    private static final String PREFIX = "hold:";

    private final Db db;

    Holds(Db db) {
        this.db = db;
    }

    public boolean required(String target) {
        return db.first("SELECT 1 AS x FROM setting WHERE key = ?", "approvalrequired:" + target) != null;
    }

    /** @return 承認待ちにしたら true。そうでなければ、すぐに使う */
    public boolean save(String target, String key, String value) {
        boolean held = required(target);
        put(held ? PREFIX + target + "|" + key : key, value);
        return held;
    }

    /** 定義を外すと調べる範囲が変わるので、承認を必須にした対象では、先に承認をやめてもらう。 */
    public void checkRemovable(String target) {
        if (required(target)) {
            throw new IllegalArgumentException("承認を必須にした対象では取り消せません。承認をやめてから取り消してください");
        }
    }

    /** 承認待ちの、使う時のキー。 */
    public List<String> waiting(String target) {
        return db.query("SELECT key FROM setting WHERE starts_with(key, ?) ORDER BY key", PREFIX + target + "|")
                .stream().map(row -> ((String) row.get("key")).substring((PREFIX + target + "|").length())).toList();
    }

    public void approve(String target) {
        for (String key : waiting(target)) {
            Map<String, Object> row = db.first("DELETE FROM setting WHERE key = ? RETURNING value",
                    PREFIX + target + "|" + key);
            // SARIF は、合否に入れる方と参考の方の片方だけを残す
            if (key.equals("import:sarif:" + target)) {
                db.update("DELETE FROM setting WHERE key = ?", "import:sarifref:" + target);
            } else if (key.equals("import:sarifref:" + target)) {
                db.update("DELETE FROM setting WHERE key = ?", "import:sarif:" + target);
                db.update("DELETE FROM fix_notice WHERE target = ? AND engine = 'sarif'", target);
                db.update("DELETE FROM finding WHERE target = ? AND engine = 'sarif'", target);
            }
            put(key, (String) row.get("value"));
        }
    }

    public void discard(String target) {
        db.update("DELETE FROM setting WHERE starts_with(key, ?)", PREFIX + target + "|");
    }

    private void put(String key, String value) {
        db.update("INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                key, value);
    }
}
