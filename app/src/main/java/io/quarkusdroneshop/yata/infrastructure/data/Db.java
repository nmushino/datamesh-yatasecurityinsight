package io.quarkusdroneshop.yata.infrastructure.data;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.agroal.api.AgroalDataSource;
import io.quarkusdroneshop.yata.domain.access.Access;
import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Date;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** 画面と定期実行が使う表の読み書き。値は必ず引数で渡し、SQL に埋め込まない。 */
@ApplicationScoped
public class Db {

    public static final ObjectMapper JSON = new ObjectMapper();

    private final AgroalDataSource dataSource;

    Db(AgroalDataSource dataSource) {
        this.dataSource = dataSource;
    }

    public void schema() {
        try (InputStream in = Db.class.getResourceAsStream("/schema.sql");
             Connection c = dataSource.getConnection(); Statement s = c.createStatement()) {
            s.execute(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (SQLException e) {
            throw new IllegalStateException("データベースを用意できません: " + e.getMessage(), e);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** 行を、列名を鍵にした形で返す。jsonb は Map と List、日時は文字列にする (API はこのまま返せる)。 */
    public List<Map<String, Object>> query(String sql, Object... args) {
        try (Connection c = dataSource.getConnection(); PreparedStatement s = prepare(c, sql, args);
             ResultSet r = s.executeQuery()) {
            ResultSetMetaData meta = r.getMetaData();
            List<Map<String, Object>> rows = new ArrayList<>();
            while (r.next()) {
                Map<String, Object> row = new LinkedHashMap<>();
                for (int i = 1; i <= meta.getColumnCount(); i++) {
                    Object value = r.getObject(i);
                    if (value != null && meta.getColumnTypeName(i).equals("jsonb")) {
                        value = JSON.readValue(value.toString(), Object.class);
                    } else if (value instanceof Timestamp t) {
                        value = t.toInstant().toString();
                    } else if (value instanceof Date d) {
                        value = d.toString();
                    }
                    row.put(meta.getColumnLabel(i), value);
                }
                rows.add(row);
            }
            return rows;
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static JsonNode tree(Object value) {
        return JSON.valueToTree(value);
    }

    public Map<String, Object> first(String sql, Object... args) {
        List<Map<String, Object>> rows = query(sql, args);
        return rows.isEmpty() ? null : rows.get(0);
    }

    public int update(String sql, Object... args) {
        try (Connection c = dataSource.getConnection(); PreparedStatement s = prepare(c, sql, args)) {
            return s.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static PreparedStatement prepare(Connection c, String sql, Object... args) throws SQLException {
        PreparedStatement s = c.prepareStatement(sql);
        for (int i = 0; i < args.length; i++) {
            if (args[i] instanceof JsonNode json) {
                s.setString(i + 1, json.toString());
            } else {
                s.setObject(i + 1, args[i]);
            }
        }
        return s;
    }

    public void audit(String actor, String action, String target, String detail) {
        update("INSERT INTO audit_log (actor, action, target, detail) VALUES (?, ?, ?, ?)", actor, action, target,
                detail);
    }

    public Access access(String user, boolean admin, boolean operator) {
        Set<String> sites = new HashSet<>();
        query("SELECT site FROM user_site WHERE username = ?", user).forEach(r -> sites.add((String) r.get("site")));
        return new Access(user, admin, operator, sites);
    }

    public boolean stopped() {
        return first("SELECT 1 AS x FROM setting WHERE key = 'emergency_stop' AND value = 'true'") != null;
    }
}
