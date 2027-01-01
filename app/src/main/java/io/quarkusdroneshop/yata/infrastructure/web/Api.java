package io.quarkusdroneshop.yata.infrastructure.web;

import java.time.temporal.ChronoUnit;
import java.time.OffsetDateTime;
import java.io.IOException;
import io.quarkusdroneshop.yata.infrastructure.engine.DetectionProbe;
import io.quarkusdroneshop.yata.infrastructure.engine.AuthzProbe;
import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.domain.access.Access;
import io.quarkusdroneshop.yata.domain.report.Report;
import io.quarkusdroneshop.yata.infrastructure.ai.Advisor;
import io.quarkusdroneshop.yata.domain.verdict.Judge;
import io.quarkusdroneshop.yata.domain.verdict.Kind;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.data.Permissions;
import io.quarkusdroneshop.yata.infrastructure.data.FixNotices;
import io.quarkusdroneshop.yata.infrastructure.run.Targets;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.security.SecureRandom;
import java.sql.Date;
import java.time.DayOfWeek;
import java.time.LocalDate;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/** 対象、実行、結果、除外、定期実行。どの操作も、ここで利用者の権限を確かめる。 */
@Path("/api")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class Api {

    @jakarta.inject.Inject
    DummyApi dummy;

    public record Registration(String name, String site, String environment, Map<String, Object> config) {}

    public record Assignment(String target, String engine, String fingerprint, String assignee) {}

    public record Fix(long run, String engine, String fingerprint, String reportedBy, String reportedOn,
                      String note) {}

    public record Exclusion(String target, String engine, String fingerprint, String reason, String expires) {}

    public record Name(String name) {}

    public record Question(String fingerprint) {}

    public record Schedule(String target, Integer weekday, String time, String scope) {}

    private final Db db;
    private final Caller caller;
    private final Advisor advisor;

    @jakarta.inject.Inject
    FixNotices fixes;

    @ConfigProperty(name = "yata.mode")
    String mode;

    Api(Db db, Caller caller, Advisor advisor) {
        this.advisor = advisor;
        this.db = db;
        this.caller = caller;
    }

    @jakarta.inject.Inject
    io.quarkusdroneshop.yata.infrastructure.data.SiteSecrets secrets;

    @GET
    @Path("/me")
    public Map<String, Object> me() {
        Access a = caller.access();
        return Map.of("name", a.user(), "admin", a.admin(), "operator", a.operator(), "sites", a.sites(), "mode",
                mode, "stopped", db.stopped(), "loginOff", caller.loginOff());
    }

    @GET
    @Path("/targets")
    public List<Map<String, Object>> targets() {
        Access a = caller.access();
        return db.query("SELECT t.name, t.site, t.environment, t.status, t.requested_by, r.id AS run_id, r.outcome, "
                + "r.evaluated_at, r.verdict->'severityCounts' AS counts, t.created_at, "
                + "(SELECT count(*) FROM run WHERE run.target = t.name) AS run_count, "
                + "(SELECT value FROM setting WHERE key = 'label:' || t.name) AS label FROM target t LEFT JOIN LATERAL "
                + "(SELECT * FROM run WHERE run.target = t.name ORDER BY id DESC LIMIT 1) r ON true ORDER BY t.name")
                .stream().filter(t -> a.sees((String) t.get("site"))).toList();
    }

    /** 終わった診断。担当サイトの対象だけを、新しい順に返す。 */
    @GET
    @Path("/runs")
    public List<Map<String, Object>> runs() {
        Access a = caller.access();
        return db.query("SELECT r.id, r.name, r.target, r.evaluated_at, r.outcome, r.verdict->'severityCounts' AS counts, "
                + "t.site FROM run r JOIN target t ON t.name = r.target ORDER BY r.id DESC LIMIT 500")
                .stream().filter(r -> a.sees((String) r.get("site"))).toList();
    }

    @POST
    @Path("/targets")
    public Map<String, Object> register(Registration r) throws java.io.IOException {
        Access a = caller.access();
        String name = Targets.name(r.name());
        if (r.site() == null || r.site().isBlank() || r.site().length() > 100) {
            throw new BadRequestException("サイトの名前が必要です");
        }
        Caller.require(a.operates(r.site()));
        if (!List.of("検証", "本番").contains(r.environment())) {
            throw new BadRequestException("環境は「検証」か「本番」です");
        }
        JsonNode config = Db.tree(r.config());
        if (a.admin()) {
            dummy.completeLogin(r.site(), config);
        }
        Targets.validate(config);
        if (a.admin()) {
            dummy.allowDummySecrets(r.site(), config);
        }
        secrets.check(r.site(), config);
        // 能動的な検査は、登録の後に管理者が有効にする
        if (config.path("web") instanceof com.fasterxml.jackson.databind.node.ObjectNode web) {
            web.remove("activeScan");
        }
        if ((config.has("mcp") || config.has("postgres") || config.has("iceberg")) && !"検証".equals(r.environment())) {
            throw new BadRequestException("MCP、Postgres、Iceberg の試験は、検証環境の対象だけで登録できます");
        }
        byte[] random = new byte[24];
        new SecureRandom().nextBytes(random);
        // 練習用のダミーを管理者が登録した場合は、ダミーが返す値を使う (手元の起動だけ)
        String token = (a.admin() ? dummy.ownerToken(config) : java.util.Optional.<String>empty())
                .orElse("yata-owner-" + HexFormat.of().formatHex(random));
        // 管理者の登録はそのまま有効。それ以外は承認を待つ
        int added = db.update("INSERT INTO target (name, site, environment, status, config, ownership_token, "
                + "requested_by, approved_by) VALUES (?, ?, ?, ?, ?::jsonb, ?, ?, ?) ON CONFLICT DO NOTHING",
                name, r.site(), r.environment(), a.admin() ? "ACTIVE" : "PENDING", config, token, a.user(),
                a.admin() ? a.user() : null);
        if (added == 0) {
            throw new BadRequestException("同じ名前の対象があります");
        }
        db.audit(a.user(), "対象の登録", name, a.admin() ? "自己承認" : "承認待ち");
        return Map.of("name", name);
    }

    @GET
    @Path("/targets/{name}")
    public Map<String, Object> target(@PathParam("name") String name) {
        Map<String, Object> row = new LinkedHashMap<>(caller.target(name));
        if (!caller.access().operates((String) row.get("site"))) {
            row.remove("ownership_token");
            row.remove("config");
        }
        Map<String, Object> label = db.first("SELECT value FROM setting WHERE key = ?", "label:" + name);
        row.put("label", label == null ? null : label.get("value"));
        row.put("held", db.query("SELECT substring(key from position('|' in key) + 1) AS key FROM setting "
                + "WHERE starts_with(key, ?) ORDER BY key", "hold:" + name + "|").stream().map(r -> r.get("key")).toList());
        row.put("runs", db.query("SELECT id, name, target, evaluated_at, outcome, verdict->'severityCounts' AS counts FROM run "
                + "WHERE target = ? ORDER BY id DESC LIMIT 30", name));
        return row;
    }

    public record UnderLoad(int minutes) {}

    /** 負荷を流している間の確認を含めた診断を1回行う。負荷は Gangi などで、呼ぶ人が先に流す。 */
    @POST
    @Path("/targets/{name}/under-load")
    public Map<String, Object> underLoad(@PathParam("name") String name, UnderLoad body) {
        Map<String, Object> target = caller.operated(name);
        if (!"検証".equals(target.get("environment")) || body == null || body.minutes() < 1 || body.minutes() > 10) {
            throw new BadRequestException("検証環境の対象で、1分から10分を指定してください");
        }
        if (db.first("SELECT 1 AS x FROM setting WHERE key = ? AND jsonb_array_length(value::jsonb->'plan'->'apis') > 0",
                "apitest:" + name) == null) {
            throw new BadRequestException("先に「API の試験」で、役割と API を保存してください");
        }
        db.update("INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                "underload:" + name, String.valueOf(body.minutes()));
        try {
            Map<String, Object> job = run(name, null);
            db.audit(caller.name(), "負荷中の確認の開始", name, body.minutes() + " 分");
            return job;
        } catch (RuntimeException e) {
            db.update("DELETE FROM setting WHERE key = ?", "underload:" + name);
            throw e;
        }
    }

    @POST
    @Path("/targets/{name}/jobs")
    public Map<String, Object> run(@PathParam("name") String name,
            @jakarta.ws.rs.QueryParam("scope") String scope) {
        Map<String, Object> target = caller.operated(name);
        if (scope != null && !scope.equals("crawl")) {
            throw new BadRequestException("指定できるのは巡回だけです");
        }
        if (scope != null && db.first("SELECT 1 AS x FROM target WHERE name = ? AND config -> 'web' IS NOT NULL", name) == null) {
            throw new BadRequestException("巡回は、画面の診断をする対象だけです");
        }
        if (db.stopped()) {
            throw new BadRequestException("緊急停止中です");
        }
        if (!target.get("status").equals("ACTIVE")) {
            throw new BadRequestException("対象が承認されていません");
        }
        Map<String, Object> job = db.first("INSERT INTO job (target, requested_by, status, scope) SELECT ?, ?, 'QUEUED', ? "
                + "WHERE NOT EXISTS (SELECT 1 FROM job WHERE target = ? AND status IN ('QUEUED', 'RUNNING')) "
                + "RETURNING id", name, caller.name(), scope == null ? "all" : scope, name);
        if (job == null) {
            throw new BadRequestException("この対象は、実行を待っているか実行中です");
        }
        db.audit(caller.name(), "実行", name, scope == null ? null : "巡回だけ");
        return job;
    }

    @GET
    @Path("/jobs")
    public List<Map<String, Object>> jobs() {
        Access a = caller.access();
        // expected は、同じ対象の直近5回の所要秒数の平均。完了予定の目安にする
        return db.query("SELECT j.*, t.site, jsonb_exists(t.config, 'web') AS web, "
                + "jsonb_exists(t.config, 'image') AS image, jsonb_exists(t.config, 'kafka') AS kafka, jsonb_exists(t.config, 'mcp') AS mcp, jsonb_exists(t.config, 'postgres') AS postgres, jsonb_exists(t.config, 'iceberg') AS iceberg, "
                + "(SELECT round(extract(epoch FROM avg(d.finished_at - d.started_at))) FROM "
                + "(SELECT finished_at, started_at FROM job WHERE target = j.target AND status = 'DONE' "
                + "ORDER BY id DESC LIMIT 5) d) AS expected, "
                + "CASE WHEN j.status = 'RUNNING' THEN j.log ELSE '' END AS log, "
                // 進捗の図の土台にする、同じ対象の前回の画面の一覧
                + "CASE WHEN j.status IN ('RUNNING', 'QUEUED') THEN (SELECT r.results->0->'coverage'->'screens' "
                + "FROM run r WHERE r.target = j.target ORDER BY r.id DESC LIMIT 1) END AS previous, "
                // 前回がないときは、登録してある画面を始めから並べる
                + "CASE WHEN j.status IN ('RUNNING', 'QUEUED') THEN t.config->'web'->'screens' END AS registered FROM job j JOIN target t ON t.name = j.target "
                + "ORDER BY j.id DESC LIMIT 100").stream().filter(j -> a.sees((String) j.get("site"))).toList();
    }

    /** 巡回だけの回の中身。 */
    @GET
    @Path("/jobs/{id}/crawl")
    public Map<String, Object> crawl(@PathParam("id") long id) {
        Access a = caller.access();
        Map<String, Object> job = db.first("SELECT j.target, j.finished_at, j.message, j.crawl::text AS crawl, t.site "
                + "FROM job j JOIN target t ON t.name = j.target WHERE j.id = ? AND j.scope = 'crawl'", id);
        if (job == null || !a.sees((String) job.get("site"))) {
            throw new NotFoundException();
        }
        Map<String, Object> out = new java.util.LinkedHashMap<>(job);
        out.put("crawl", job.get("crawl") == null ? null : Db.JSON.convertValue(Db.tree(readJson(job.get("crawl"))),
                Map.class));
        return out;
    }

    private static JsonNode readJson(Object text) {
        try {
            return Db.JSON.readTree((String) text);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** 結果が残らなかった依頼 (失敗、中止) を一覧から消す。結果のある診断は消せない。操作の記録は残る。 */
    @DELETE
    @Path("/jobs/{id}")
    public void deleteJob(@PathParam("id") long id) {
        Map<String, Object> job = db.first("SELECT target, status, message FROM job WHERE id = ?", id);
        if (job == null) {
            throw new NotFoundException();
        }
        String target = (String) job.get("target");
        caller.operated(target);
        if (db.update("DELETE FROM job WHERE id = ? AND status IN ('FAILED', 'STOPPED', 'DONE') AND run_id IS NULL", id) == 0) {
            throw new BadRequestException("削除できるのは、診断の結果がない回だけです");
        }
        db.audit(caller.name(), "結果のない診断の削除", target, (String) job.get("message"));
    }

    /**
     * 選んだ診断の結果と、結果のない回をまとめて消す。管理者だけ。元に戻せない。
     * 対象ごとの最新の結果は、今の指摘と次の比較の元になるので残す。消す回を指す指摘は、残る次の回に付け替える。
     */
    @POST
    @Path("/runs/delete")
    public Map<String, Object> deleteRuns(Map<String, Object> body) {
        caller.admin();
        List<Long> runs = ids(body.get("runs"));
        List<Long> jobs = ids(body.get("jobs"));
        Map<Long, Map<String, Object>> gone = new java.util.TreeMap<>();
        int kept = 0;
        for (Long id : runs) {
            Map<String, Object> run = db.first("SELECT target, mode FROM run WHERE id = ?", id);
            if (run == null) {
                continue;
            }
            if (db.first("SELECT 1 AS x FROM run WHERE target = ? AND mode = ? AND id > ?", run.get("target"),
                    run.get("mode"), id) == null) {
                kept++;
            } else {
                gone.put(id, run);
            }
        }
        for (var entry : gone.entrySet()) {
            long id = entry.getKey();
            Object target = entry.getValue().get("target");
            Object mode = entry.getValue().get("mode");
            long next = db.query("SELECT id FROM run WHERE target = ? AND mode = ? AND id > ? ORDER BY id", target, mode, id)
                    .stream().map(r -> ((Number) r.get("id")).longValue()).filter(n -> !gone.containsKey(n))
                    .findFirst().orElseThrow();
            db.update("UPDATE finding SET first_run = ? WHERE first_run = ?", next, id);
            db.update("UPDATE finding SET last_run = ? WHERE last_run = ?", next, id);
            db.update("UPDATE notification SET run_id = NULL WHERE run_id = ?", id);
            db.update("DELETE FROM job WHERE run_id = ?", id);
            // SBOM、画面の写真、AI の回答は、一緒に消える
            db.update("DELETE FROM run WHERE id = ?", id);
            db.audit(caller.name(), "診断の結果の削除", (String) target, "回 " + id);
        }
        int removed = gone.size();
        for (Long id : jobs) {
            Map<String, Object> job = db.first("SELECT target FROM job WHERE id = ?", id);
            if (job != null && db.update("DELETE FROM job WHERE id = ? AND status IN ('FAILED', 'STOPPED', 'DONE') "
                    + "AND run_id IS NULL", id) > 0) {
                removed++;
                db.audit(caller.name(), "結果のない診断の削除", (String) job.get("target"), "依頼 " + id);
            }
        }
        return Map.of("deleted", removed, "kept", kept);
    }

    private static List<Long> ids(Object value) {
        if (value == null) {
            return List.of();
        }
        if (!(value instanceof List<?> list) || list.size() > 500
                || !list.stream().allMatch(v -> v instanceof Number)) {
            throw new BadRequestException("削除する回の指定が不正です (500件まで)");
        }
        return list.stream().map(v -> ((Number) v).longValue()).distinct().toList();
    }

    @GET
    @Path("/runs/{id}")
    public Map<String, Object> result(@PathParam("id") long id) {
        Map<String, Object> run = runRow(id);
        String target = (String) run.get("target");
        List<Map<String, Object>> findings = new ArrayList<>();
        JsonNode diff = Db.tree(run.get("diff"));
        Map<String, Map<String, Object>> notices = fixes.of(target, (String) run.get("mode"));
        for (String state : List.of("added", "continuing", "unconfirmed", "resolved")) {
            for (JsonNode item : diff.path(state)) {
                String engine = item.path("engine").asText();
                String fingerprint = item.path("finding").path("fingerprint").asText();
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("diff", state);
                f.put("engine", engine);
                f.put("finding", Db.JSON.convertValue(item.path("finding"), Map.class));
                f.put("record", db.first("SELECT status, assignee, due FROM finding WHERE target = ? AND mode = ? "
                        + "AND engine = ? AND fingerprint = ?", target, run.get("mode"), engine, fingerprint));
                f.put("exclusion", db.first("SELECT id, status, reason, expires, requested_by, approved_by, "
                        + "self_approved FROM exclusion WHERE target = ? AND engine = ? AND fingerprint = ? "
                        + "ORDER BY id DESC LIMIT 1", target, engine, fingerprint));
                f.put("fix", notices.get(engine + " " + fingerprint));
                findings.add(f);
            }
        }
        Map<String, Object> result = new LinkedHashMap<>(run);
        result.remove("diff");
        result.remove("report");
        // 到達の一覧は、エンジンの結果の中にある
        List<Object> reach = new ArrayList<>();
        Db.tree(run.get("results")).forEach(r -> r.path("reach")
                .forEach(c -> reach.add(Db.JSON.convertValue(c, Map.class))));
        result.put("reach", reach);
        result.put("findings", findings);
        result.put("sbom", db.first("SELECT 1 AS x FROM sbom WHERE run_id = ?", id) != null);
        result.put("operates", caller.access().operates((String) caller.target(target).get("site")));
        return result;
    }

    /** 保存した評価。まだなければ空。 */
    @GET
    @Path("/runs/{id}/advice")
    public Map<String, Object> savedAdvice(@PathParam("id") long id,
            @jakarta.ws.rs.QueryParam("fingerprint") String fingerprint) {
        String target = (String) runRow(id).get("target");
        Caller.require(caller.access().operates((String) caller.target(target).get("site")));
        Map<String, Object> row = db.first("SELECT value::text AS value FROM advice WHERE run_id = ? AND fingerprint = ?",
                id, fingerprint == null ? "" : fingerprint);
        return row == null ? Map.of()
                : Db.JSON.convertValue(Db.tree(readJson(row.get("value"))), Map.class);
    }

    /** 手元のモデルによる評価。指摘を指定すれば1件、なければ結果の全体。答えは評価し直すまで残し、合否には使わない。 */
    @POST
    @Path("/runs/{id}/advice")
    public Map<String, Object> advice(@PathParam("id") long id, Question question) {
        Map<String, Object> run = runRow(id);
        String target = (String) run.get("target");
        Caller.require(caller.access().operates((String) caller.target(target).get("site")));
        List<Map<String, Object>> findings = new ArrayList<>();
        JsonNode diff = Db.tree(run.get("diff"));
        for (String state : List.of("added", "continuing", "unconfirmed")) {
            for (JsonNode item : diff.path(state)) {
                JsonNode f = item.path("finding");
                if (question.fingerprint() != null && !question.fingerprint().equals(f.path("fingerprint").asText())) {
                    continue;
                }
                // 値が入らない項目だけを渡す
                Map<String, Object> entry = new LinkedHashMap<>();
                for (String key : List.of("checkId", "severity", "summary", "location")) {
                    entry.put(key, f.path(key).asText());
                }
                for (String key : List.of("component", "cve", "rule")) {
                    if (f.path("evidence").hasNonNull(key)) {
                        entry.put(key, f.path("evidence").get(key).asText());
                    }
                }
                findings.add(entry);
            }
        }
        if (findings.isEmpty()) {
            throw new BadRequestException("評価する指摘がありません");
        }
        // 重いものから。小さいモデルに入る件数にする
        findings.sort(java.util.Comparator.comparing(f -> List.of("HIGH", "MEDIUM", "LOW").indexOf((String) f.get("severity"))));
        try {
            String text = advisor.advise(findings.subList(0, Math.min(30, findings.size())));
            db.audit(caller.name(), "AI の評価", target, "run " + id);
            Map<String, Object> answer = Map.of("text", text, "model", advisor.model().orElse(""),
                    "count", Math.min(30, findings.size()), "total", findings.size(), "by", caller.name(),
                    "at", java.time.OffsetDateTime.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString());
            db.update("INSERT INTO advice (run_id, fingerprint, value) VALUES (?, ?, ?::jsonb) "
                    + "ON CONFLICT (run_id, fingerprint) DO UPDATE SET value = excluded.value",
                    id, question.fingerprint() == null ? "" : question.fingerprint(), Db.tree(answer));
            return answer;
        } catch (IllegalStateException e) {
            throw new BadRequestException(e.getMessage());
        }
    }

    @GET
    @Path("/runs/{id}/sbom/{format}")
    public jakarta.ws.rs.core.Response sbom(@PathParam("id") long id, @PathParam("format") String format) {
        runRow(id);
        Map<String, Object> row = db.first("SELECT value FROM sbom WHERE run_id = ? AND format = ?", id, format);
        if (row == null) {
            throw new NotFoundException();
        }
        return download(row.get("value"), "yata-run" + id + (format.equals("cyclonedx") ? ".cdx.json" : ".spdx.json"));
    }

    /**
     * この回の脆弱性を OpenVEX で出す。Yata は影響がないことを確かめないので、状態はすべて affected。
     * 除外を承認したものは、その理由を対応の欄に書く。
     */
    @GET
    @Path("/runs/{id}/vex")
    public jakarta.ws.rs.core.Response vex(@PathParam("id") long id) {
        Map<String, Object> run = runRow(id);
        String target = (String) run.get("target");
        Caller.require(caller.access().operates((String) caller.target(target).get("site")));
        Map<String, String> purls = new java.util.HashMap<>();
        Map<String, Object> bom = db.first("SELECT value FROM sbom WHERE run_id = ? AND format = 'cyclonedx'", id);
        if (bom != null) {
            readJson(bom.get("value")).path("components").forEach(c -> purls.put(
                    c.path("name").asText() + "@" + c.path("version").asText(), c.path("purl").asText()));
        }
        Map<String, String> excluded = new java.util.HashMap<>();
        db.query("SELECT engine, fingerprint, reason FROM exclusion WHERE target = ? AND status = 'APPROVED' "
                + "AND expires >= current_date", target).forEach(e -> excluded.put(
                        e.get("engine") + "/" + e.get("fingerprint"), (String) e.get("reason")));
        List<Map<String, Object>> statements = new ArrayList<>();
        JsonNode diff = Db.tree(run.get("diff"));
        for (String state : List.of("added", "continuing", "unconfirmed")) {
            for (JsonNode item : diff.path(state)) {
                JsonNode f = item.path("finding");
                JsonNode evidence = f.path("evidence");
                if (!evidence.hasNonNull("cve")) {
                    continue;
                }
                String name = evidence.path("component").asText();
                String installed = evidence.path("installed").asText();
                String reason = excluded.get(item.path("engine").asText() + "/" + f.path("fingerprint").asText());
                String fixed = evidence.path("fixed").asText();
                statements.add(Map.of("vulnerability", Map.of("name", evidence.path("cve").asText()),
                        "products", List.of(Map.of("@id", purls.getOrDefault(name + "@" + installed,
                                "pkg:generic/" + name + "@" + installed))),
                        "status", "affected",
                        "action_statement", reason != null ? "リスクを受け入れて除外: " + reason
                                : fixed.isEmpty() ? "直ったバージョンはまだありません" : fixed + " に更新する"));
            }
        }
        Map<String, Object> document = new java.util.LinkedHashMap<>();
        document.put("@context", "https://openvex.dev/ns/v0.2.0");
        document.put("@id", "urn:yata:run:" + id);
        document.put("author", "Yata Security Insight");
        document.put("timestamp", run.get("evaluated_at").toString());
        document.put("version", 1);
        document.put("statements", statements);
        return download(Db.tree(document).toString(), "yata-run" + id + ".openvex.json");
    }

    private static jakarta.ws.rs.core.Response download(Object body, String file) {
        return jakarta.ws.rs.core.Response.ok(body, "application/json")
                .header("Content-Disposition", "attachment; filename=\"" + file + "\"").build();
    }

    @PUT
    @Path("/runs/{id}/name")
    public void name(@PathParam("id") long id, Name body) {
        String target = (String) runRow(id).get("target");
        Caller.require(caller.access().operates((String) caller.target(target).get("site")));
        String name = body.name() == null ? "" : body.name().strip();
        if (name.length() > 100) {
            throw new BadRequestException("名前は100文字までです");
        }
        db.update("UPDATE run SET name = NULLIF(?, '') WHERE id = ?", name, id);
        db.audit(caller.name(), "レポートの名前", target, "run " + id);
    }

    /** 診断が送った要求 (メソッドとパスだけ)。OpenAPI との照合に使う。 */
    @GET
    @Path("/runs/{id}/requests")
    public List<Map<String, String>> requests(@PathParam("id") long id) {
        runRow(id);
        Map<String, Object> job = db.first("SELECT log FROM job WHERE run_id = ?", id);
        return job == null ? List.of() : REQUEST.matcher((String) job.get("log")).results()
                .map(m -> Map.of("method", m.group(1), "path", m.group(2))).distinct().toList();
    }

    private static final java.util.regex.Pattern REQUEST = java.util.regex.Pattern
            .compile("(?m)^\\S+ (GET|POST|PUT|DELETE|PATCH) (/\\S*) → \\d{3}$");

    @GET
    @Path("/detection")
    public Map<String, Object> detection() {
        caller.access();
        Map<String, Object> saved = db.first("SELECT value::jsonb AS saved FROM setting WHERE key = 'detection'");
        Map<String, Object> result = new LinkedHashMap<>();
        if (saved != null && saved.get("saved") instanceof Map<?, ?> m) {
            m.forEach((k, v) -> result.put(String.valueOf(k), v));
        }
        return result;
    }

    /** 監視が気づくはずの動きを起こす。承認された検証環境の対象だけ。 */
    @POST
    @Path("/detection/probe")
    public Map<String, Object> probeDetection(Map<String, Object> body) throws InterruptedException {
        caller.admin();
        String name = String.valueOf(body.get("target"));
        String action = String.valueOf(body.get("action"));
        Map<String, Object> target = caller.target(name);
        if (!"検証".equals(target.get("environment")) || !"ACTIVE".equals(target.get("status"))) {
            throw new BadRequestException("検知の試験は、承認された検証環境の対象だけで試せます");
        }
        if (db.stopped()) {
            throw new BadRequestException("緊急停止中です");
        }
        var web = Db.tree(target.get("config")).path("web");
        if (!web.has("baseUrl")) {
            throw new BadRequestException("画面の診断をする対象を選びます");
        }
        String base = web.path("baseUrl").asText();
        String token = (String) target.get("ownership_token");
        var authz = saved("authz:" + name).path("plan");
        var apitest = saved("apitest:" + name).path("plan");
        String started = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        String summary;
        try {
            if ("urls".equals(action)) {
                List<String> paths = new ArrayList<>();
                paths.add(web.path("startPath").asText("/"));
                web.path("screens").forEach(p -> paths.add(p.asText()));
                authz.path("pages").forEach(p -> paths.add(p.path("path").asText()));
                summary = DetectionProbe.manyPages(base, token, paths);
            } else if ("forbidden".equals(action)) {
                if (!authz.has("pages")) {
                    throw new BadRequestException("先に「権限の比較」で、期待する権限を保存します");
                }
                summary = DetectionProbe.forbiddenPages(base, token,
                        Db.JSON.convertValue(authz, AuthzProbe.Plan.class), System::getenv);
            } else if ("login".equals(action)) {
                String userEnv = apitest.path("loginLimit").path("usernameEnv").asText("");
                String loginPath = apitest.path("loginPath").asText(authz.path("loginPath").asText("/login"));
                summary = DetectionProbe.loginFailures(base, token, loginPath,
                        userEnv.matches("YATA_SECRET_[A-Z0-9_]+") ? System.getenv(userEnv) : null);
            } else {
                throw new BadRequestException("その動きは試せません");
            }
        } catch (IOException | IllegalArgumentException e) {
            throw new BadRequestException("試せませんでした: " + e.getMessage());
        }
        db.audit(caller.name(), "検知の試験の実行", name, action);
        return Map.of("started", started, "summary", summary);
    }

    private com.fasterxml.jackson.databind.JsonNode saved(String key) {
        Map<String, Object> row = db.first("SELECT value::jsonb AS saved FROM setting WHERE key = ?", key);
        return row == null ? Db.tree(Map.of()) : Db.tree(row.get("saved"));
    }

    @PUT
    @Path("/detection")
    public void saveDetection(Map<String, Object> body) {
        Access a = caller.access();
        Caller.require(a.admin() || a.operator());
        String value = Db.tree(Map.of("state", body.get("state"), "saved_by", caller.name())).toString();
        if (value.length() > 20_000) {
            throw new BadRequestException("入力が長すぎます");
        }
        db.update("INSERT INTO setting (key, value) VALUES ('detection', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", value);
        db.audit(caller.name(), "検知の試験の保存", null, null);
    }

    private void shotReader(long id) {
        String target = (String) runRow(id).get("target");
        Caller.require(caller.access().operates((String) caller.target(target).get("site")));
    }

    @GET
    @Path("/runs/{id}/screenshots")
    public List<Map<String, Object>> screenshots(@PathParam("id") long id) {
        shotReader(id);
        return db.query("SELECT id, path FROM screenshot WHERE run_id = ? ORDER BY id", id);
    }

    @GET
    @Path("/runs/{id}/screenshots/{shot}")
    @Produces("image/png")
    public byte[] screenshot(@PathParam("id") long id, @PathParam("shot") long shot) {
        shotReader(id);
        Map<String, Object> row = db.first("SELECT png FROM screenshot WHERE id = ? AND run_id = ?", shot, id);
        if (row == null) {
            throw new NotFoundException();
        }
        return (byte[]) row.get("png");
    }

    private Map<String, Object> runRow(long id) {
        Map<String, Object> run = db.first("SELECT * FROM run WHERE id = ?", id);
        if (run == null) {
            throw new NotFoundException();
        }
        caller.target((String) run.get("target"));
        return run;
    }

    @GET
    @Path("/runs/{id}/report.html")
    @Produces(MediaType.TEXT_HTML + ";charset=UTF-8")
    public String report(@PathParam("id") long id) {
        Map<String, Object> run = runRow(id);
        String html = Report.decorate((String) run.get("report"), (String) run.get("name"));
        // 保存した本文は変えず、この結果にある指摘の今の状態を重ねる
        var notices = fixes.of((String) run.get("target"), (String) run.get("mode"));
        List<String[]> rows = new ArrayList<>();
        JsonNode diff = Db.tree(run.get("diff"));
        for (String state : List.of("added", "continuing", "unconfirmed", "resolved")) {
            for (JsonNode item : diff.path(state)) {
                var n = notices.get(item.path("engine").asText() + " " + item.path("finding").path("fingerprint").asText());
                if (n != null) {
                    rows.add(new String[] {(String) n.get("severity"), (String) n.get("summary"),
                            (String) n.get("location"), n.get("reported_on") + " " + n.get("reported_by"),
                            (String) n.get("note"), (String) n.get("label"),
                            Report.name(Db.JSON.convertValue(item.path("finding"), io.quarkusdroneshop.yata.model.Finding.class)),
                            Report.place(Db.JSON.convertValue(item.path("finding"), io.quarkusdroneshop.yata.model.Finding.class))});
                }
            }
        }
        return Report.withFixes(html, java.time.LocalDate.now().toString(), rows);
    }

    /** ほかの道具で読める形 (SARIF 2.1.0)。 */
    @GET
    @Path("/runs/{id}/report.sarif")
    public Response sarif(@PathParam("id") long id) {
        Map<String, Object> run = runRow(id);
        return Response.ok(Sarif.of(Db.tree(run.get("diff")))).type("application/sarif+json")
                .header("Content-Disposition", "attachment; filename=yata-run-" + id + ".sarif").build();
    }

    /** この結果で見えた MCP のツールの定義を、承認した定義にする。 */
    @POST
    @Path("/runs/{id}/mcp-pin")
    public Map<String, Object> pin(@PathParam("id") long id) {
        caller.admin();
        Map<String, Object> run = runRow(id);
        Map<String, List<String>> pins = new LinkedHashMap<>();
        for (JsonNode result : Db.tree(run.get("results"))) {
            if ("mcp-probe".equals(result.path("engine").asText())) {
                result.path("subjects").forEach(x -> {
                    String[] pair = x.asText().split(" ", 2);
                    pins.computeIfAbsent(pair[0], k -> new ArrayList<>()).add(pair[1]);
                });
            }
        }
        if (pins.isEmpty()) {
            throw new BadRequestException("この結果には、MCP のツールの定義がありません");
        }
        String target = (String) run.get("target");
        db.update("DELETE FROM setting WHERE key = ?", "mcppin:" + target);
        db.update("INSERT INTO setting (key, value) VALUES (?, ?)", "mcppin:" + target,
                Db.JSON.valueToTree(pins).toString());
        db.audit(caller.name(), "MCP のツールの定義の承認", target, pins.size() + " 件");
        return Map.of("tools", pins.size());
    }

    @GET
    @Path("/runs/{id}/report.json")
    public Response json(@PathParam("id") long id) {
        Map<String, Object> run = new LinkedHashMap<>(runRow(id));
        run.remove("report");
        return Response.ok(run).header("Content-Disposition", "attachment; filename=yata-run-" + id + ".json")
                .build();
    }

    @PUT
    @Path("/findings")
    public void assign(Assignment a) {
        caller.operated(a.target());
        if (a.assignee() != null && a.assignee().length() > 100) {
            throw new BadRequestException("担当者の名前が長すぎます");
        }
        db.update("UPDATE finding SET assignee = ? WHERE target = ? AND engine = ? AND fingerprint = ?",
                a.assignee(), a.target(), a.engine(), a.fingerprint());
        db.audit(caller.name(), "担当の記録", a.target(), a.fingerprint() + " → " + a.assignee());
    }

    /** 修正の連絡を記録する。同じ指摘にもう一度記録すると、そこから確かめ直す。 */
    @PUT
    @Path("/findings/fix")
    public void fix(Fix f) {
        Map<String, Object> run = runRow(f.run());
        String target = (String) run.get("target");
        caller.operated(target);
        String by = f.reportedBy() == null ? "" : f.reportedBy().strip();
        String note = f.note() == null ? "" : f.note().strip();
        if (by.isEmpty() || by.length() > 100 || note.length() > 500) {
            throw new BadRequestException("連絡してきた人は100文字まで、内容は500文字までで入れてください");
        }
        java.time.LocalDate on;
        try {
            on = java.time.LocalDate.parse(f.reportedOn());
        } catch (java.time.DateTimeException | NullPointerException e) {
            throw new BadRequestException("連絡の日付が必要です");
        }
        int added = db.update("INSERT INTO fix_notice (target, mode, engine, fingerprint, reported_by, reported_on, "
                + "note, recorded_by, recorded_run) SELECT target, mode, engine, fingerprint, ?, ?::date, ?, ?, "
                + "(SELECT max(id) FROM run r WHERE r.target = finding.target AND r.mode = finding.mode) FROM finding "
                + "WHERE target = ? AND mode = ? AND engine = ? AND fingerprint = ? ON CONFLICT (target, mode, engine, "
                + "fingerprint) DO UPDATE SET reported_by = excluded.reported_by, reported_on = excluded.reported_on, "
                + "note = excluded.note, recorded_by = excluded.recorded_by, recorded_run = excluded.recorded_run",
                by, on.toString(), note, caller.name(), target, run.get("mode"), f.engine(), f.fingerprint());
        if (added == 0) {
            throw new BadRequestException("指摘が見つかりません");
        }
        db.audit(caller.name(), "修正の連絡の記録", target, f.fingerprint() + " (" + by + "、" + on + ")");
    }

    @DELETE
    @Path("/runs/{id}/fix/{engine}/{fingerprint}")
    public void cancelFix(@PathParam("id") long id, @PathParam("engine") String engine,
                          @PathParam("fingerprint") String fingerprint) {
        Map<String, Object> run = runRow(id);
        String target = (String) run.get("target");
        caller.operated(target);
        db.update("DELETE FROM fix_notice WHERE target = ? AND mode = ? AND engine = ? AND fingerprint = ?", target,
                run.get("mode"), engine, fingerprint);
        db.audit(caller.name(), "修正の連絡の取り消し", target, fingerprint);
    }

    @POST
    @Path("/exclusions")
    public void exclude(Exclusion e) {
        caller.operated(e.target());
        // コンポーネントの除外は RHACS の例外を正とする
        if ("rhacs".equals(e.engine())) {
            throw new BadRequestException("このコンポーネントの除外は、RHACS で申請します");
        }
        LocalDate expires = LocalDate.parse(e.expires());
        if (e.reason() == null || e.reason().isBlank() || e.reason().length() > 1000
                || expires.isBefore(LocalDate.now()) || expires.isAfter(LocalDate.now().plusYears(1))) {
            throw new BadRequestException("理由と、今日から1年以内の期限が必要です");
        }
        if (db.first("SELECT 1 AS x FROM finding WHERE target = ? AND engine = ? AND fingerprint = ?", e.target(),
                e.engine(), e.fingerprint()) == null) {
            throw new NotFoundException();
        }
        db.update("INSERT INTO exclusion (target, engine, fingerprint, reason, expires, status, requested_by) "
                + "VALUES (?, ?, ?, ?, ?, 'PENDING', ?)", e.target(), e.engine(), e.fingerprint(), e.reason(),
                Date.valueOf(expires), caller.name());
        db.audit(caller.name(), "除外の申請", e.target(), e.engine() + "/" + e.fingerprint());
    }

    @GET
    @Path("/components")
    public List<Map<String, Object>> components() {
        Access a = caller.access();
        return db.query("SELECT f.target, t.site, f.engine, f.detail->>'severity' AS severity, "
                + "f.detail->'evidence'->>'component' AS component, f.detail->'evidence'->>'cve' AS cve, f.due, "
                + "f.detail->'evidence'->>'installed' AS installed, f.detail->'evidence'->>'fixed' AS fixed, "
                + "f.last_run FROM finding f JOIN target t ON t.name = f.target WHERE f.status = 'OPEN' AND "
                + "f.engine IN ('trivy', 'rhacs', 'deps') ORDER BY severity, component, cve LIMIT 2000")
                .stream().filter(c -> a.sees((String) c.get("site"))).toList();
    }

    /** 対象ごとの、最後に作ったコンポーネントの一覧 (SBOM) にあるコンポーネント。 */
    @GET
    @Path("/libraries")
    public List<Map<String, Object>> libraries() {
        Access a = caller.access();
        return db.query("SELECT b.target, t.site, c->>'name' AS name, c->>'group' AS grp, c->>'version' AS version, "
                + "c->>'purl' AS purl FROM (SELECT DISTINCT ON (r.target) r.target, s.value FROM sbom s "
                + "JOIN run r ON r.id = s.run_id WHERE s.format = 'cyclonedx' ORDER BY r.target, r.id DESC) b "
                + "JOIN target t ON t.name = b.target, jsonb_array_elements(b.value::jsonb->'components') c "
                + "WHERE c->>'type' = 'library'")
                .stream().filter(c -> a.sees((String) c.get("site"))).toList();
    }

    /** 影響シミュレーションの入力値。全体で1つを保存し、ログインした人が読める。 */
    @GET
    @Path("/loss")
    public Map<String, Object> loss() {
        caller.access();
        Map<String, Object> saved = db.first("SELECT value::jsonb AS saved FROM setting WHERE key = 'loss'");
        Map<String, Object> result = new LinkedHashMap<>();
        if (saved != null && saved.get("saved") instanceof Map<?, ?> m) {
            m.forEach((k, v) -> result.put(String.valueOf(k), v));
        }
        result.put("versions", db.query("SELECT value::jsonb AS saved FROM setting WHERE key LIKE 'loss-version:%' "
                + "ORDER BY key DESC LIMIT 30").stream().map(r -> r.get("saved")).toList());
        return result;
    }

    @PUT
    @Path("/loss")
    public void saveLoss(Map<String, Object> body) {
        Access a = caller.access();
        Caller.require(a.admin() || a.operator());
        String note = body.get("note") instanceof String n ? n.strip() : "";
        if (note.length() > 100) {
            throw new BadRequestException("バージョンの名前は100文字までです");
        }
        String value = Db.tree(Map.of("state", body.get("state"), "saved_by", caller.name())).toString();
        if (value.length() > 20_000) {
            throw new BadRequestException("入力が長すぎます");
        }
        keepEarlierLoss();
        saveLossVersion(body.get("state"), caller.name(), note);
        db.update("INSERT INTO setting (key, value) VALUES ('loss', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", value);
        db.audit(caller.name(), "影響シミュレーションの保存", null, null);
    }

    /** バージョンを残す仕組みより前に保存した内容は、書き換えたり初期値に戻したりする前に、最初のバージョンにする。 */
    private void keepEarlierLoss() {
        if (db.first("SELECT 1 AS found FROM setting WHERE key LIKE 'loss-version:%'") != null) {
            return;
        }
        Map<String, Object> before = db.first("SELECT value::jsonb AS saved FROM setting WHERE key = 'loss'");
        if (before != null && before.get("saved") instanceof Map<?, ?> m) {
            saveLossVersion(m.get("state"), String.valueOf(m.get("saved_by")), "バージョンを残す前の内容");
        }
    }

    private void saveLossVersion(Object state, String by, String note) {
        Map<String, Object> last = db.first("SELECT key FROM setting WHERE key LIKE 'loss-version:%' ORDER BY key DESC LIMIT 1");
        int no = last == null ? 1 : Integer.parseInt(((String) last.get("key")).substring("loss-version:".length())) + 1;
        db.update("INSERT INTO setting (key, value) VALUES (?, ?)", String.format("loss-version:%06d", no),
                Db.tree(Map.of("no", no, "note", note, "saved_by", by, "saved_at",
                        java.time.OffsetDateTime.now().toString(), "state", state)).toString());
    }

    @DELETE
    @Path("/loss")
    public void resetLoss() {
        Access a = caller.access();
        Caller.require(a.admin() || a.operator());
        keepEarlierLoss();
        db.update("DELETE FROM setting WHERE key = 'loss'");
        db.audit(caller.name(), "影響シミュレーションを初期値に戻す", null, null);
    }

    /** 監査に出す証跡。期待値のバージョンと承認者、試した組、判定、除外、修正の連絡をまとめる。値は含まない。 */
    @GET
    @Path("/targets/{name}/evidence")
    public Response evidence(@PathParam("name") String name) {
        Map<String, Object> target = caller.target(name);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("target", name);
        out.put("site", target.get("site"));
        out.put("environment", target.get("environment"));
        out.put("generatedAt", java.time.OffsetDateTime.now().toString());
        out.put("generatedBy", caller.name());
        out.put("permissionVersions", Db.JSON.convertValue(Permissions.versions(db, name), List.class));
        Map<String, Object> last = db.first("SELECT id, mode, evaluated_at, outcome, policy_version, verdict, results "
                + "FROM run WHERE target = ? ORDER BY id DESC LIMIT 1", name);
        if (last != null) {
            List<Object> reach = new ArrayList<>();
            List<Map<String, Object>> engines = new ArrayList<>();
            Db.tree(last.remove("results")).forEach(r -> {
                engines.add(Map.of("engine", r.path("engine").asText(), "version", r.path("engineVersion").asText(),
                        "startedAt", r.path("startedAt").asText()));
                r.path("reach").forEach(c -> reach.add(Db.JSON.convertValue(c, Map.class)));
            });
            last.put("engines", engines);
            last.put("reach", reach);
        }
        out.put("latestRun", last);
        out.put("exclusions", db.query("SELECT engine, fingerprint, reason, expires, status, requested_by, approved_by, "
                + "self_approved FROM exclusion WHERE target = ? ORDER BY id", name));
        out.put("fixReports", db.query("SELECT mode, engine, fingerprint, reported_by, reported_on, recorded_by "
                + "FROM fix_notice WHERE target = ?", name));
        return Response.ok(out).header("Content-Disposition", "attachment; filename=yata-evidence-" + name + ".json")
                .build();
    }

    @GET
    @Path("/rules")
    public Map<String, Object> rules() {
        caller.access();
        Map<String, Object> rules = new LinkedHashMap<>();
        rules.put("version", Judge.POLICY_VERSION);
        var saved = db.first("SELECT value FROM setting WHERE key = 'coverage_min'");
        int min = saved == null ? Judge.MIN_COVERAGE_PERCENT : Integer.parseInt((String) saved.get("value"));
        rules.put("coverageMin", min);
        rules.put("conditions", List.of("「高」の指摘がない (承認された除外を除く)", "調べた画面が " + min + "% 以上",
                "イメージの署名を確かめられる", "必要な確認がすべて実行できている (できなければ「判定できない」)",
                "脆弱性情報の日付: Trivy と RHACS は3日以内、ZAP のルールは14日以内", "結果が7日以内のもの",
                "手元モードの結果は「参考」"));
        Map<String, Object> checks = new LinkedHashMap<>();
        for (Kind kind : Kind.values()) {
            checks.put(kind.name(), kind.requiredChecks());
        }
        rules.put("checks", checks);
        return rules;
    }

    @GET
    @Path("/schedules")
    public List<Map<String, Object>> schedules() {
        Access a = caller.access();
        return db.query("SELECT s.*, t.site FROM schedule s JOIN target t ON t.name = s.target ORDER BY s.id")
                .stream().filter(s -> a.sees((String) s.get("site"))).toList();
    }

    @POST
    @Path("/schedules")
    public void schedule(Schedule s) {
        caller.operated(s.target());
        LocalTime time = LocalTime.parse(s.time());
        if (s.weekday() != null) {
            DayOfWeek.of(s.weekday());
        }
        String scope = s.scope() == null ? "all" : s.scope();
        if (!List.of("all", "parts", "crawl").contains(scope)) {
            throw new BadRequestException("内容が不正です");
        }
        if (scope.equals("parts") && db.first("SELECT 1 FROM target WHERE name = ? AND config -> 'image' IS NOT NULL",
                s.target()) == null) {
            throw new BadRequestException("コンポーネントの検査は、イメージのある対象だけです");
        }
        if (scope.equals("crawl") && db.first("SELECT 1 FROM target WHERE name = ? AND config -> 'web' IS NOT NULL",
                s.target()) == null) {
            throw new BadRequestException("巡回は、画面のある対象だけです");
        }
        // 予定の時刻を過ぎた日に登録しても、その回は実行も見送りの通知もしない
        LocalDate last = time.isBefore(LocalTime.now()) ? LocalDate.now() : LocalDate.now().minusDays(1);
        db.update("INSERT INTO schedule (target, weekday, time, last_date, created_by, scope) "
                + "VALUES (?, ?, ?, ?, ?, ?)",
                s.target(), s.weekday(), time.toString(), Date.valueOf(last), caller.name(), scope);
        db.audit(caller.name(), "定期実行の登録", s.target(), time + Map.of("all", "", "parts", " コンポーネントの検査", "crawl", " 巡回").get(scope));
    }

    @DELETE
    @Path("/schedules/{id}")
    public void unschedule(@PathParam("id") long id) {
        Map<String, Object> row = db.first("SELECT target FROM schedule WHERE id = ?", id);
        if (row == null) {
            throw new NotFoundException();
        }
        caller.operated((String) row.get("target"));
        db.update("DELETE FROM schedule WHERE id = ?", id);
        db.audit(caller.name(), "定期実行の削除", (String) row.get("target"), null);
    }

    @GET
    @Path("/notifications")
    public List<Map<String, Object>> notifications() {
        Access a = caller.access();
        return db.query("SELECT n.*, t.site FROM notification n JOIN target t ON t.name = n.target ORDER BY n.id DESC "
                + "LIMIT 50").stream().filter(n -> a.sees((String) n.get("site"))).toList();
    }
}
