package io.quarkusdroneshop.yata.infrastructure.store;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.agroal.api.AgroalDataSource;
import io.quarkusdroneshop.yata.domain.verdict.Judge;
import io.quarkusdroneshop.yata.domain.finding.Diff;
import io.quarkusdroneshop.yata.domain.finding.OpenFinding;
import io.quarkusdroneshop.yata.domain.verdict.Verdict;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

/** 実行と指摘を PostgreSQL に残す。 */
@ApplicationScoped
public class Store {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final AgroalDataSource dataSource;

    Store(AgroalDataSource dataSource) {
        this.dataSource = dataSource;
    }

    public record Saved(Diff diff, Verdict verdict) {}

    public record Recorded(long run, Saved saved) {}

    /**
     * 残っている指摘を読み、判定し、保存するまでを1つの取引にする。同じ対象の判定は順番に行う。
     *
     * @param judge 残っている指摘から、差分と合否を作る
     */
    public Recorded record(String target, String mode, OffsetDateTime now, List<EngineResult> results,
                        Function<List<OpenFinding>, Saved> judge, List<String> carried) throws SQLException {
        try (Connection c = dataSource.getConnection()) {
            schema(c);
            c.setAutoCommit(false);
            try {
                try (PreparedStatement lock = c.prepareStatement("SELECT pg_advisory_xact_lock(hashtext(?))")) {
                    lock.setString(1, target);
                    lock.execute();
                }
                Saved saved = judge.apply(open(c, target, mode));
                long run = insertRun(c, target, mode, now, saved.verdict(), results);
                try (PreparedStatement s = c.prepareStatement("UPDATE run SET carried = ?::jsonb WHERE id = ?")) {
                    s.setString(1, json(carried));
                    s.setLong(2, run);
                    s.executeUpdate();
                }
                // 持ち越した指摘は、今回は調べていないので「最後に出た回」を変えない
                for (OpenFinding f : saved.diff().added()) {
                    upsert(c, target, mode, run, f, "OPEN", carried);
                }
                for (OpenFinding f : saved.diff().continuing()) {
                    upsert(c, target, mode, run, f, "OPEN", carried);
                }
                for (OpenFinding f : saved.diff().resolved()) {
                    upsert(c, target, mode, run, f, "RESOLVED", carried);
                }
                c.commit();
                return new Recorded(run, saved);
            } catch (SQLException | RuntimeException e) {
                c.rollback();
                throw e;
            }
        }
    }

    private static void schema(Connection c) throws SQLException {
        try (InputStream in = Store.class.getResourceAsStream("/schema.sql"); Statement s = c.createStatement()) {
            s.execute(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static List<OpenFinding> open(Connection c, String target, String mode) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("SELECT engine, detail::text, scope::text FROM finding "
                + "WHERE target = ? AND mode = ? AND status = 'OPEN' ORDER BY engine, fingerprint")) {
            s.setString(1, target);
            s.setString(2, mode);
            try (ResultSet r = s.executeQuery()) {
                List<OpenFinding> open = new ArrayList<>();
                while (r.next()) {
                    open.add(new OpenFinding(r.getString(1), JSON.readValue(r.getString(2), Finding.class),
                            JSON.readValue(r.getString(3), new TypeReference<List<String>>() {})));
                }
                return open;
            } catch (JsonProcessingException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private static long insertRun(Connection c, String target, String mode, OffsetDateTime now, Verdict verdict,
                                  List<EngineResult> results) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("INSERT INTO run (target, mode, evaluated_at, outcome, "
                + "policy_version, verdict, results) VALUES (?, ?, ?, ?, ?, ?::jsonb, ?::jsonb) RETURNING id")) {
            s.setString(1, target);
            s.setString(2, mode);
            s.setObject(3, now);
            s.setString(4, verdict.outcome().name());
            s.setString(5, verdict.policyVersion());
            s.setString(6, json(verdict));
            s.setString(7, json(results));
            try (ResultSet r = s.executeQuery()) {
                r.next();
                return r.getLong(1);
            }
        }
    }

    /** 判定の後で作るレポートと差分を、その回に残す。 */
    public void report(long run, Object diff, String html) throws SQLException {
        try (Connection c = dataSource.getConnection();
             PreparedStatement s = c.prepareStatement("UPDATE run SET diff = ?::jsonb, report = ? WHERE id = ?")) {
            s.setString(1, json(diff));
            s.setString(2, html);
            s.setLong(3, run);
            s.executeUpdate();
        }
    }

    /** 承認されて期限内の除外。 */
    /** 調べた画面の割合の下限。保存がなければ初期値。 */
    public int minCoverage() throws SQLException {
        try (var c = dataSource.getConnection();
             var p = c.prepareStatement("SELECT value FROM setting WHERE key = 'coverage_min'");
             var r = p.executeQuery()) {
            return r.next() ? Integer.parseInt(r.getString(1)) : Judge.MIN_COVERAGE_PERCENT;
        }
    }

    public Set<String> excluded(String target) throws SQLException {
        try (Connection c = dataSource.getConnection()) {
            schema(c);
            try (PreparedStatement s = c.prepareStatement("SELECT engine || '/' || fingerprint FROM exclusion "
                    + "WHERE target = ? AND status = 'APPROVED' AND expires >= current_date")) {
                s.setString(1, target);
                try (ResultSet r = s.executeQuery()) {
                    Set<String> keys = new HashSet<>();
                    while (r.next()) {
                        keys.add(r.getString(1));
                    }
                    return keys;
                }
            }
        }
    }

    private static void upsert(Connection c, String target, String mode, long run, OpenFinding f, String status,
                               List<String> carried) throws SQLException {
        if (carried.contains(f.engine())) {
            return;
        }
        try (PreparedStatement s = c.prepareStatement("INSERT INTO finding (target, mode, engine, fingerprint, "
                + "status, first_run, last_run, detail, scope, due) VALUES (?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, "
                + "current_date + ?) "
                + "ON CONFLICT (target, mode, engine, fingerprint) DO UPDATE SET status = excluded.status, "
                + "last_run = excluded.last_run, detail = excluded.detail, scope = excluded.scope")) {
            s.setString(1, target);
            s.setString(2, mode);
            s.setString(3, f.engine());
            s.setString(4, f.finding().fingerprint());
            s.setString(5, status);
            s.setLong(6, run);
            s.setLong(7, run);
            s.setString(8, json(f.finding()));
            s.setString(9, json(f.scope()));
            // 期限の目安: 高は10日、中は1か月、低は3か月
            s.setInt(10, switch (f.finding().severity()) {
                case "HIGH" -> 10;
                case "MEDIUM" -> 30;
                default -> 90;
            });
            s.executeUpdate();
        }
    }

    private static String json(Object value) {
        try {
            return JSON.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
