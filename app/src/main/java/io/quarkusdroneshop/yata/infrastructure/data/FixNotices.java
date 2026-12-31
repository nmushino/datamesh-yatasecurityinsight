package io.quarkusdroneshop.yata.infrastructure.data;

import io.quarkusdroneshop.yata.domain.finding.FixState;
import jakarta.enterprise.context.ApplicationScoped;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 指摘の修正の連絡と、今の状態。 */
@ApplicationScoped
public class FixNotices {

    private static final String SELECT = "SELECT n.engine, n.fingerprint, n.reported_by, n.reported_on::text AS "
            + "reported_on, n.note, n.recorded_by, n.recorded_run, f.status, f.last_run, f.detail->>'summary' AS "
            + "summary, f.detail->>'severity' AS severity, f.detail->>'location' AS location, (SELECT max(r.id) FROM "
            + "run r WHERE r.target = n.target AND r.mode = n.mode "
            + "AND NOT jsonb_exists(coalesce(r.carried, '[]'), n.engine)) AS latest_run FROM fix_notice n JOIN finding f "
            + "ON f.target = n.target AND f.mode = n.mode AND f.engine = n.engine AND f.fingerprint = n.fingerprint "
            + "WHERE n.target = ? AND n.mode = ?";

    private final Db db;

    FixNotices(Db db) {
        this.db = db;
    }

    /** キーは「エンジン 指摘の番号」。 */
    public Map<String, Map<String, Object>> of(String target, String mode) {
        Map<String, Map<String, Object>> notices = new LinkedHashMap<>();
        for (Map<String, Object> row : db.query(SELECT + " ORDER BY n.reported_on, n.engine", target, mode)) {
            FixState state = FixState.of("RESOLVED".equals(row.get("status")), number(row.get("last_run")),
                    number(row.get("recorded_run")), number(row.get("latest_run")));
            Map<String, Object> notice = new LinkedHashMap<>(row);
            notice.put("state", state.name());
            notice.put("label", state.label());
            notices.put(row.get("engine") + " " + row.get("fingerprint"), notice);
        }
        return notices;
    }

    /** この診断で、直したはずの指摘がまた出た件数。 */
    public long stillPresent(String target, String mode, long run) {
        return of(target, mode).values().stream().filter(n -> FixState.STILL_PRESENT.name().equals(n.get("state"))
                && number(n.get("last_run")) == run).count();
    }

    private static long number(Object value) {
        return value == null ? 0 : ((Number) value).longValue();
    }
}
