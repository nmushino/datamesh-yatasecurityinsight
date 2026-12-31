package io.quarkusdroneshop.yata.infrastructure.data;

import jakarta.enterprise.context.ApplicationScoped;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 保持期間を過ぎた記録の削除 (docs/design.md の8章)。管理者が件数を確かめて実行した時だけ消す。
 * 対象ごとの最新の1回分と、操作の記録は消さない。
 */
@ApplicationScoped
public class Retention {

    /** @param statements 上から順に実行する */
    private record Rule(String label, String period, String count, List<String> statements) {}

    private static final String OLD = "SELECT id FROM run WHERE evaluated_at < now() - interval '%s' "
            + "AND id NOT IN (SELECT max(id) FROM run GROUP BY target, mode)";
    private static final String REMOVED = "<!DOCTYPE html><html lang=\"ja\"><meta charset=\"utf-8\"><body>"
            + "<p>保持期間を過ぎたため、レポートの本文は削除しました。</p></body></html>";

    private static final List<Rule> RULES = rules();

    private final Db db;

    Retention(Db db) {
        this.db = db;
    }

    private static List<Rule> rules() {
        String month = OLD.formatted("30 days");
        String quarter = OLD.formatted("90 days");
        String report = OLD.formatted("3 years");
        // 指摘が指している回は、合否の記録を残す
        String gone = OLD.formatted("5 years") + " AND id NOT IN (SELECT first_run FROM finding "
                + "UNION SELECT last_run FROM finding)";
        String emptied = "'{\"added\":[],\"continuing\":[],\"resolved\":[],\"unconfirmed\":[]}'::jsonb";
        String resolved = "status = 'RESOLVED' AND last_run IN (" + report + ")";
        String log = "log <> '' AND finished_at < now() - interval '30 days'";
        String exclusion = "expires < current_date - interval '3 years'";
        return List.of(
                rule("画面の写真", "30日", "screenshot WHERE run_id IN (" + month + ")",
                        "DELETE FROM screenshot WHERE run_id IN (" + month + ")"),
                rule("実行の記録", "30日", "job WHERE " + log, "UPDATE job SET log = '' WHERE " + log),
                rule("診断の生データ", "90日", "run WHERE results <> '[]'::jsonb AND id IN (" + quarter + ")",
                        "UPDATE run SET results = '[]'::jsonb WHERE results <> '[]'::jsonb AND id IN (" + quarter + ")"),
                rule("レポートの本文と差分", "3年", "run WHERE diff IS DISTINCT FROM " + emptied + " AND id IN ("
                        + report + ")", "UPDATE run SET report = '" + REMOVED.replace("'", "''") + "', diff = "
                        + emptied + " WHERE diff IS DISTINCT FROM " + emptied + " AND id IN (" + report + ")"),
                rule("解消した指摘と対応の履歴", "3年", "finding WHERE " + resolved,
                        "DELETE FROM fix_notice WHERE (target, mode, engine, fingerprint) IN (SELECT target, mode, "
                                + "engine, fingerprint FROM finding WHERE " + resolved + ")",
                        "DELETE FROM finding WHERE " + resolved),
                rule("期限が切れた除外", "3年", "exclusion WHERE " + exclusion, "DELETE FROM exclusion WHERE " + exclusion),
                rule("合否と件数の記録", "5年", "run WHERE id IN (" + gone + ")",
                        "DELETE FROM job WHERE run_id IN (" + gone + ")", "DELETE FROM run WHERE id IN (" + gone + ")"));
    }

    private static Rule rule(String label, String period, String from, String... statements) {
        return new Rule(label, period, "SELECT count(*) AS n FROM " + from, List.of(statements));
    }

    /** いま消える件数。何も変えない。 */
    public List<Map<String, Object>> preview() {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Rule r : RULES) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("label", r.label());
            row.put("period", r.period());
            row.put("count", ((Number) db.first(r.count()).get("n")).longValue());
            rows.add(row);
        }
        return rows;
    }

    /** 削除して、種類ごとの件数を返す。 */
    public String run() {
        StringBuilder done = new StringBuilder();
        for (Map<String, Object> row : preview()) {
            done.append(done.isEmpty() ? "" : "、").append(row.get("label")).append(' ').append(row.get("count"));
        }
        RULES.forEach(r -> r.statements().forEach(sql -> db.update(sql)));
        return done.toString();
    }
}
