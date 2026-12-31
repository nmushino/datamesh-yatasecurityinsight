package io.quarkusdroneshop.yata.infrastructure.web;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.infrastructure.engine.Rhacs;
import io.quarkusdroneshop.yata.infrastructure.engine.SarifImport;
import io.quarkusdroneshop.yata.infrastructure.engine.OpenScap;
import io.quarkusdroneshop.yata.infrastructure.run.Targets;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkusdroneshop.yata.infrastructure.engine.ApiProbe;
import io.quarkusdroneshop.yata.infrastructure.engine.AuthzProbe;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.run.JobRunner;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.PUT;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/** 管理者だけの操作: 状態、承認、操作の記録、担当サイト、通知先。 */
@Path("/api/admin")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class AdminApi {

    @jakarta.inject.Inject
    DummyApi dummy;

    public record Stop(boolean stopped) {}

    public record Site(String username, String site) {}

    public record Decision(boolean approve) {}

    private final Db db;
    private final Caller caller;
    private final JobRunner jobs;

    @ConfigProperty(name = "yata.mode")
    String mode;
    @ConfigProperty(name = "yata.zap.image")
    String zapImage;
    @ConfigProperty(name = "yata.webhook-url")
    Optional<String> webhook;

    @jakarta.inject.Inject
    LoginSwitch login;

    AdminApi(Db db, Caller caller, JobRunner jobs) {
        this.db = db;
        this.caller = caller;
        this.jobs = jobs;
    }

    @GET
    @Path("/status")
    public Map<String, Object> status() {
        caller.admin();
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("mode", mode);
        status.put("stopped", db.stopped());
        status.put("zapImage", zapImage);
        status.put("webhook", webhook.filter(u -> !u.isBlank()).isPresent());
        status.put("engines", db.query("SELECT DISTINCT ON (e->>'engine') e->>'engine' AS engine, "
                + "e->>'engineVersion' AS version, e->>'feedDate' AS feed_date, e->>'startedAt' AS last_used "
                + "FROM run, jsonb_array_elements(results) e ORDER BY e->>'engine', run.id DESC"));
        status.put("jobs", db.query("SELECT status, count(*) AS count FROM job GROUP BY status ORDER BY status"));
        return status;
    }

    @POST
    @Path("/stop")
    public void stop(Stop s) {
        caller.admin();
        db.update("INSERT INTO setting (key, value) VALUES ('emergency_stop', ?) "
                + "ON CONFLICT (key) DO UPDATE SET value = excluded.value", String.valueOf(s.stopped()));
        if (s.stopped()) {
            jobs.stop();
        }
        db.audit(caller.name(), s.stopped() ? "緊急停止" : "緊急停止の解除", null, null);
    }

    @GET
    @Path("/approvals")
    public Map<String, Object> approvals() {
        caller.admin();
        return Map.of("targets", db.query("SELECT name, site, environment, config, requested_by, created_at "
                + "FROM target WHERE status = 'PENDING' ORDER BY created_at"),
                "exclusions", db.query("SELECT e.*, f.detail->>'summary' AS summary, f.detail->>'severity' AS severity, "
                        + "f.detail->>'location' AS location FROM exclusion e LEFT JOIN LATERAL (SELECT detail FROM "
                        + "finding WHERE target = e.target AND engine = e.engine AND fingerprint = e.fingerprint "
                        + "LIMIT 1) f ON true WHERE e.status IN ('PENDING', 'APPROVED') ORDER BY e.id"));
    }

    /** 対象と、その結果、指摘、除外、予定を消す。同じ名前で登録し直しても、前の結果は見えない。操作の記録は残る。 */
    @DELETE
    @Path("/targets/{name}")
    public void delete(@PathParam("name") String name) {
        caller.freshAdmin();
        if (db.first("SELECT 1 AS x FROM job WHERE target = ? AND status IN ('QUEUED', 'RUNNING') LIMIT 1", name) != null) {
            throw new BadRequestException("この対象は、実行を待っているか実行中です");
        }
        if (db.first("SELECT 1 AS x FROM target WHERE name = ?", name) == null) {
            throw new NotFoundException();
        }
        // 外部キーの順に消す
        for (String table : new String[] {"schedule", "job", "exclusion", "notification", "fix_notice", "finding", "run"}) {
            db.update("DELETE FROM " + table + " WHERE target = ?", name);
        }
        db.update("DELETE FROM setting WHERE key IN (?, ?, ?)", "deps:" + name, "vex:" + name, "openapi:" + name);
        db.update("DELETE FROM setting WHERE key IN (?, ?, ?)", "apitest:" + name, "permissions:" + name,
                "mcppin:" + name);
        db.update("DELETE FROM setting WHERE key IN (?, ?, ?, ?)", "import:openscap:" + name, "import:rhacs:" + name,
                "import:sarif:" + name, "import:sarifref:" + name);
        db.update("DELETE FROM setting WHERE key = ?", "kafkaexpect:" + name);
        db.update("DELETE FROM setting WHERE key IN (?, ?, ?, ?)", "approvalrequired:" + name,
                "configpending:" + name, "confighistory:" + name, "crawl:" + name);
        holds.discard(name);
        db.update("DELETE FROM setting WHERE key IN (?, ?)", "permdraft:" + name, "label:" + name);
        db.update("DELETE FROM target WHERE name = ?", name);
        db.audit(caller.name(), "対象の削除", name, null);
    }

    public record Rename(String name) {}

    /** 結果と予定を残したまま、対象の名前を変える。操作の記録と、作成済みのレポートの本文は変えない。 */
    @PUT
    @Path("/targets/{name}/name")
    public void rename(@PathParam("name") String name, Rename body) {
        caller.admin();
        String to = body.name() == null ? "" : body.name().strip();
        if (!to.matches("[a-z0-9][a-z0-9-]{0,62}")) {
            throw new BadRequestException("名前は、英小文字、数字、- で63文字までです");
        }
        if (db.first("SELECT 1 AS x FROM job WHERE target = ? AND status IN ('QUEUED', 'RUNNING') LIMIT 1", name) != null) {
            throw new BadRequestException("この対象は、実行を待っているか実行中です");
        }
        if (db.first("SELECT 1 AS x FROM target WHERE name = ?", name) == null) {
            throw new NotFoundException();
        }
        if (db.first("SELECT 1 AS x FROM target WHERE name = ?", to) != null) {
            throw new BadRequestException("その名前の対象はすでにあります");
        }
        // 外部キーは文の終わりに確かめられるので、1つの文でまとめて変える
        StringBuilder sql = new StringBuilder("WITH t AS (UPDATE target SET name = ? WHERE name = ?)");
        List<Object> values = new ArrayList<>(List.of(to, name));
        for (String table : new String[] {"run", "finding", "fix_notice", "exclusion", "notification", "schedule", "job"}) {
            sql.append(", ").append(table).append("_renamed AS (UPDATE ").append(table)
                    .append(" SET target = ? WHERE target = ?)");
            values.add(to);
            values.add(name);
        }
        db.query(sql.append(" SELECT 1 AS x").toString(), values.toArray());
        for (String prefix : new String[] {"apitest:", "permissions:", "mcppin:", "permdraft:", "import:openscap:", "import:rhacs:", "import:sarif:", "import:sarifref:", "kafkaexpect:", "approvalrequired:",
                "configpending:", "confighistory:", "crawl:", "deps:", "vex:", "openapi:", "label:"}) {
            db.update("UPDATE setting SET key = ? WHERE key = ?", prefix + to, prefix + name);
        }
        holds.discard(name);
        db.audit(caller.name(), "対象の名前の変更", to, "変更前: " + name);
    }

    /**
     * 対象の設定を変える。指定した項目だけを置き換え、null は外す。所有確認の値は変えない。
     */
    @PUT
    @Path("/targets/{name}/config")
    public Map<String, Object> configure(@PathParam("name") String name, Map<String, Object> body) {
        caller.admin();
        return Map.of("pending", apply(name, body, setting("approvalrequired:" + name) != null));
    }

    public record Approval(boolean required) {}

    /** この対象の設定の変更を、承認してから使うかを決める。やめると、申請中の変更は捨てる。 */
    @PUT
    @Path("/targets/{name}/approval")
    public void approval(@PathParam("name") String name, Approval body) {
        caller.freshAdmin();
        caller.target(name);
        if (body.required()) {
            save("approvalrequired:" + name, "true");
        } else {
            db.update("DELETE FROM setting WHERE key IN (?, ?)", "approvalrequired:" + name, "configpending:" + name);
            holds.discard(name);
        }
        db.audit(caller.name(), body.required() ? "設定の承認を必須にする" : "設定の承認をやめる", name, null);
    }

    @GET
    @Path("/targets/{name}/changes")
    public Map<String, Object> changes(@PathParam("name") String name) {
        caller.admin();
        Map<String, Object> target = caller.target(name);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("required", setting("approvalrequired:" + name) != null);
        var pending = json(setting("configpending:" + name));
        if (pending != null) {
            var config = Db.tree(target.get("config"));
            Map<String, Object> items = new LinkedHashMap<>();
            pending.path("body").fields().forEachRemaining(e -> {
                if (!java.util.Objects.equals(config.get(e.getKey()), e.getValue().isNull() ? null : e.getValue())) {
                    items.put(e.getKey(), Map.of("before", text(config.get(e.getKey())), "after", text(e.getValue())));
                }
            });
            out.put("pending", Map.of("by", pending.path("by").asText(), "at", pending.path("at").asText(),
                    "items", items));
        }
        var history = json(setting("confighistory:" + name));
        out.put("history", history == null ? List.of() : Db.JSON.convertValue(history, List.class));
        return out;
    }

    /** 申請中の変更を使う。自分の申請も承認できるが、記録に残す。 */
    @POST
    @Path("/targets/{name}/changes")
    public void approve(@PathParam("name") String name) {
        caller.admin();
        var pending = json(setting("configpending:" + name));
        if (pending == null) {
            throw new NotFoundException();
        }
        Map<String, Object> body = new LinkedHashMap<>();
        pending.path("body").fields().forEachRemaining(e -> body.put(e.getKey(),
                e.getValue().isNull() ? null : Db.JSON.convertValue(e.getValue(), Object.class)));
        apply(name, body, false);
        String requestedBy = pending.path("by").asText();
        var history = json(setting("confighistory:" + name));
        var versions = history == null ? Db.JSON.createArrayNode() : (com.fasterxml.jackson.databind.node.ArrayNode) history;
        versions.addObject().put("version", versions.size())
                .put("at", java.time.OffsetDateTime.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString())
                .put("requestedBy", requestedBy).put("approvedBy", caller.name())
                .put("changed", String.join(", ", body.keySet()));
        save("confighistory:" + name, versions.toString());
        db.update("DELETE FROM setting WHERE key = ?", "configpending:" + name);
        db.audit(caller.name(), "設定の変更の承認", name,
                caller.name().equals(requestedBy) ? "自己承認" : "申請 " + requestedBy);
    }

    @DELETE
    @Path("/targets/{name}/changes")
    public void reject(@PathParam("name") String name) {
        caller.admin();
        caller.target(name);
        db.update("DELETE FROM setting WHERE key = ?", "configpending:" + name);
        db.audit(caller.name(), "設定の変更の取り下げ", name, null);
    }

    private String setting(String key) {
        Map<String, Object> row = db.first("SELECT value FROM setting WHERE key = ?", key);
        return row == null ? null : (String) row.get("value");
    }

    private void save(String key, String value) {
        db.update("INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                key, value);
    }

    private static com.fasterxml.jackson.databind.JsonNode json(String value) {
        try {
            return value == null ? null : Db.JSON.readTree(value);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String text(com.fasterxml.jackson.databind.JsonNode node) {
        return node == null || node.isNull() ? "なし" : node.toString();
    }

    /** 設定を確かめて反映する。hold なら反映せず、申請として残す。申請として残したら true。 */
    private boolean apply(String name, Map<String, Object> body, boolean hold) {
        Map<String, Object> target = caller.target(name);
        if (!"検証".equals(target.get("environment"))
                && body.keySet().stream().anyMatch(List.of("postgres", "iceberg", "mcp")::contains)) {
            throw new BadRequestException("MCP、Postgres、Iceberg の試験は、検証環境の対象だけで設定できます");
        }
        if (db.first("SELECT 1 AS x FROM job WHERE target = ? AND status IN ('QUEUED', 'RUNNING') LIMIT 1", name) != null) {
            throw new BadRequestException("この対象は、実行を待っているか実行中です");
        }
        ObjectNode config = (ObjectNode) Db.tree(target.get("config")).deepCopy();
        List<String> changed = new ArrayList<>();
        for (var entry : body.entrySet()) {
            if (!List.of("web", "image", "kafka", "postgres", "iceberg", "mcp", "repo").contains(entry.getKey())) {
                throw new BadRequestException("知らない項目です: " + entry.getKey());
            }
            var before = config.get(entry.getKey());
            if (entry.getValue() == null) {
                config.remove(entry.getKey());
            } else {
                config.set(entry.getKey(), Db.JSON.valueToTree(entry.getValue()));
            }
            if (!java.util.Objects.equals(before, config.get(entry.getKey()))) {
                changed.add(entry.getKey());
            }
        }
        if (changed.isEmpty()) {
            return false;
        }
        try {
            Targets.validate(config);
            dummy.allowDummySecrets((String) target.get("site"), config);
            secrets.check((String) target.get("site"), config);
        } catch (java.io.IOException e) {
            throw new IllegalStateException("ダミーの値を読めません", e);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(e.getMessage());
        }
        if (hold) {
            // 先の申請に重ねる。同じ項目は、後の内容にする
            var pending = json(setting("configpending:" + name));
            var merged = pending == null ? Db.JSON.createObjectNode() : (ObjectNode) pending.path("body");
            body.forEach((key, value) -> merged.set(key, value == null
                    ? com.fasterxml.jackson.databind.node.NullNode.getInstance() : Db.JSON.valueToTree(value)));
            var next = Db.JSON.createObjectNode().put("by", caller.name()).put("at", java.time.OffsetDateTime.now()
                    .truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString());
            next.set("body", merged);
            save("configpending:" + name, next.toString());
            db.audit(caller.name(), "設定の変更の申請", name, String.join(", ", changed));
            return true;
        }
        db.update("UPDATE target SET config = ?::jsonb WHERE name = ?", config.toString(), name);
        db.audit(caller.name(), "対象の設定の変更", name, String.join(", ", changed));
        return false;
    }

    @jakarta.inject.Inject
    io.quarkusdroneshop.yata.infrastructure.data.Retention retention;

    @jakarta.inject.Inject
    io.quarkusdroneshop.yata.infrastructure.data.SiteSecrets secrets;


    @jakarta.inject.Inject
    io.quarkusdroneshop.yata.infrastructure.data.Holds holds;

    /** 承認待ちの定義と取り込みを使う。 */
    @POST
    @Path("/targets/{name}/holds")
    public void approveHolds(@PathParam("name") String name) {
        caller.admin();
        caller.target(name);
        List<String> keys = holds.waiting(name);
        holds.approve(name);
        db.audit(caller.name(), "定義と取り込みの承認", name, String.join(", ", keys));
    }

    @DELETE
    @Path("/targets/{name}/holds")
    public void rejectHolds(@PathParam("name") String name) {
        caller.admin();
        caller.target(name);
        holds.discard(name);
        db.audit(caller.name(), "定義と取り込みの取り下げ", name, null);
    }

    public record RetentionSetting(boolean enabled, boolean auto) {}

    /** 保持期間を過ぎて、いま消える件数。 */
    @GET
    @Path("/retention")
    public Map<String, Object> retention() {
        caller.admin();
        return Map.of("enabled", setting("retention") != null, "auto", setting("retention.auto") != null,
                "items", retention.preview());
    }

    @PUT
    @Path("/retention")
    public void retention(RetentionSetting body) {
        caller.admin();
        if (body.enabled()) {
            save("retention", "true");
        } else {
            db.update("DELETE FROM setting WHERE key = 'retention'");
        }
        // 自動の削除は、手動の削除を使う設定にした上で選ぶ。元に戻せないので、ログインし直しを求める
        if (body.enabled() && body.auto()) {
            caller.freshAdmin();
            save("retention.auto", "true");
        } else {
            db.update("DELETE FROM setting WHERE key = 'retention.auto'");
        }
        db.audit(caller.name(), body.enabled() ? "保持期間の削除を使う" : "保持期間の削除を使わない", null, null);
    }

    /** 手動の削除。自動の削除は、管理者が有効にした場合に JobRunner が1日1回行う。 */
    @POST
    @Path("/retention")
    public void purge() {
        caller.freshAdmin();
        if (setting("retention") == null) {
            throw new BadRequestException("保持期間の削除は、オフになっています");
        }
        db.audit(caller.name(), "保持期間を過ぎた記録の削除", null, retention.run());
    }

    /** 外部の検査の結果。次の診断から判定に入る。content はファイルの中身。 */
    public record Imported(String content, String digest, String scannedOn, String feedDate, Boolean count) {}

    private static final List<String> IMPORTS = List.of("openscap", "rhacs", "sarif");

    @GET
    @Path("/targets/{name}/imports")
    public Map<String, Object> imports(@PathParam("name") String name) {
        caller.admin();
        caller.target(name);
        Map<String, Object> out = new LinkedHashMap<>();
        for (String kind : List.of("openscap", "rhacs", "sarif", "sarifref")) {
            Map<String, Object> row = db.first("SELECT value FROM setting WHERE key = ?", "import:" + kind + ":" + name);
            if (row != null) {
                com.fasterxml.jackson.databind.JsonNode saved;
                try {
                    saved = Db.JSON.readTree((String) row.get("value"));
                } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
                    throw new IllegalStateException(e);
                }
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("startedAt", saved.path("startedAt").asText());
                entry.put("findings", saved.path("findings").size());
                if (kind.equals("sarifref")) {
                    entry.put("list", Db.JSON.convertValue(saved.path("findings"), List.class));
                }
                out.put(kind, entry);
            }
        }
        return out;
    }

    @PUT
    @Path("/targets/{name}/imports/{kind}")
    public void importResult(@PathParam("name") String name, @PathParam("kind") String kind, Imported body) {
        caller.admin();
        var target = caller.target(name);
        if (!IMPORTS.contains(kind) || body == null || body.content() == null) {
            throw new BadRequestException("取り込むファイルを指定してください");
        }
        EngineResult result;
        try {
            if (kind.equals("openscap")) {
                result = OpenScap.parse(body.content(), mode);
            } else if (kind.equals("sarif")) {
                result = SarifImport.parse(Db.JSON.readTree(body.content()), mode, day(body.scannedOn()));
            } else {
                String digest = body.digest() == null || body.digest().isBlank() ? null : body.digest().strip();
                if (Db.tree(target.get("config")).has("image") && (digest == null || !digest.matches("sha256:[0-9a-f]{64}"))) {
                    throw new IllegalArgumentException("調べたイメージの sha256 を指定してください");
                }
                result = Rhacs.parse(Db.JSON.readTree(body.content()), name, digest, mode,
                        day(body.scannedOn()), day(body.feedDate()));
            }
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(e.getMessage());
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new BadRequestException("JSON を読めません");
        }
        String stored = kind;
        if (kind.equals("sarif")) {
            // 合否に入れないものは参考。入れ方を変えたら、もう一方は残さない
            stored = Boolean.TRUE.equals(body.count()) ? "sarif" : "sarifref";
            if (!holds.required(name)) {
            db.update("DELETE FROM setting WHERE key = ?", "import:" + (stored.equals("sarif") ? "sarifref:" : "sarif:") + name);
            if (stored.equals("sarifref")) {
                db.update("DELETE FROM fix_notice WHERE target = ? AND engine = 'sarif'", name);
                db.update("DELETE FROM finding WHERE target = ? AND engine = 'sarif'", name);
            }
            }
        }
        holds.save(name, "import:" + stored + ":" + name, Db.tree(Db.JSON.valueToTree(result)).toString());
        db.audit(caller.name(), "検査の結果の取り込み", name, kind);
    }

    @DELETE
    @Path("/targets/{name}/imports/{kind}")
    public void removeImport(@PathParam("name") String name, @PathParam("kind") String kind) {
        caller.admin();
        caller.target(name);
        holds.checkRemovable(name);
        db.update("DELETE FROM setting WHERE key IN (?, ?)", "import:" + kind + ":" + name, "import:" + kind + "ref:" + name);
        // 残すと「未確認」のままになり、判定できなくなる。過去の診断のレポートは残る
        db.update("DELETE FROM fix_notice WHERE target = ? AND engine = ?", name, kind);
        db.update("DELETE FROM finding WHERE target = ? AND engine = ?", name, kind);
        db.audit(caller.name(), "取り込んだ結果の取り消し", name, kind);
    }

    private static String day(String value) {
        try {
            return java.time.LocalDate.parse(value == null ? "" : value)
                    .atStartOfDay(java.time.ZoneId.systemDefault()).toOffsetDateTime().toString();
        } catch (java.time.format.DateTimeParseException e) {
            throw new IllegalArgumentException("日付を指定してください");
        }
    }

    public record Coverage(int percent) {}

    /** 合格の条件のうち、変えられるのは画面の割合の下限だけ。 */
    @PUT
    @Path("/coverage-min")
    public void coverageMin(Coverage body) {
        caller.admin();
        if (body == null || body.percent() < 50 || body.percent() > 100) {
            throw new BadRequestException("画面の割合の下限は、50 から 100 です");
        }
        db.update("INSERT INTO setting (key, value) VALUES ('coverage_min', ?) ON CONFLICT (key) DO UPDATE "
                + "SET value = excluded.value", String.valueOf(body.percent()));
        db.audit(caller.name(), "合格の条件の変更", null, "画面の割合の下限 " + body.percent() + "%");
    }

    public record Screenshots(boolean on) {}

    public record TargetSite(String site) {}

    /** 対象のサイトを変える。移す先で使える秘密の値の名前だけを持つ対象に限る。 */
    @PUT
    @Path("/targets/{name}/site")
    public void site(@PathParam("name") String name, TargetSite body) {
        caller.admin();
        Map<String, Object> target = caller.target(name);
        String site = body == null || body.site() == null ? "" : body.site().strip();
        if (site.isEmpty() || site.length() > 100) {
            throw new BadRequestException("サイトは100文字までで指定してください");
        }
        secrets.check(site, Db.tree(target.get("config")));
        Map<String, Object> plan = db.first("SELECT value FROM setting WHERE key = ?", "apitest:" + name);
        if (plan != null) {
            try {
                secrets.check(site, Db.JSON.readTree((String) plan.get("value")));
            } catch (java.io.IOException e) {
                throw new IllegalStateException("API の試験の設定を読めません", e);
            }
        }
        db.update("UPDATE target SET site = ? WHERE name = ?", site, name);
        db.audit(caller.name(), "対象のサイトの変更", name, "変更前: " + target.get("site") + " 変更後: " + site);
    }

    public record Label(String label) {}

    /** 画面に出す名前。日本語も使える。空にすると外す。URL と記録には、対象の名前を使い続ける。 */
    @PUT
    @Path("/targets/{name}/label")
    public void label(@PathParam("name") String name, Label body) {
        caller.admin();
        caller.target(name);
        String label = body == null || body.label() == null ? "" : body.label().strip();
        if (label.length() > 100 || label.chars().anyMatch(Character::isISOControl)) {
            throw new BadRequestException("表示名は100文字までです");
        }
        if (label.isEmpty()) {
            db.update("DELETE FROM setting WHERE key = ?", "label:" + name);
        } else {
            db.update("INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    "label:" + name, label);
        }
        db.audit(caller.name(), "対象の表示名の変更", name, label.isEmpty() ? "外す" : label);
    }

    public record ActiveScan(boolean on) {}

    /** 能動的な検査 (攻撃の要求を送る) の切り替え。検証環境の、画面の診断をする対象だけ。 */
    @PUT
    @Path("/targets/{name}/active-scan")
    public void activeScan(@PathParam("name") String name, ActiveScan body) {
        caller.admin();
        caller.target(name);
        if (db.update("UPDATE target SET config = jsonb_set(config, '{web,activeScan}', to_jsonb(?::boolean)) "
                + "WHERE name = ? AND config->'web' IS NOT NULL AND (environment = '検証' OR NOT ?::boolean)",
                Boolean.toString(body.on()), name, Boolean.toString(body.on())) == 0) {
            throw new BadRequestException("能動的な検査は、画面の診断をする検証環境の対象だけで有効にできます");
        }
        db.audit(caller.name(), body.on() ? "能動的な検査を有効にする" : "能動的な検査をやめる", name, null);
    }

    /** 画面キャプチャを撮るかの切り替え。画面の値が写るので、検証環境だけ。やめると、残っている画像も消す。 */
    @PUT
    @Path("/targets/{name}/screenshots")
    public void screenshots(@PathParam("name") String name, Screenshots body) {
        caller.admin();
        if (db.update("UPDATE target SET config = jsonb_set(config, '{web,screenshots}', to_jsonb(?::boolean)) "
                + "WHERE name = ? AND config->'web' IS NOT NULL AND (environment = '検証' OR NOT ?::boolean)",
                Boolean.toString(body.on()), name, Boolean.toString(body.on())) == 0) {
            throw new BadRequestException("画面キャプチャは、画面の診断をする検証環境の対象だけで撮れます");
        }
        if (!body.on()) {
            db.update("DELETE FROM screenshot WHERE run_id IN (SELECT id FROM run WHERE target = ?)", name);
        }
        db.audit(caller.name(), body.on() ? "画面キャプチャを有効にした" : "画面キャプチャをやめた", name, null);
    }

    @PUT
    @Path("/authz/{name}")
    public void plan(@PathParam("name") String name, Map<String, Object> body) {
        caller.admin();
        caller.target(name);
        try {
            AuthzProbe.Plan plan = Db.JSON.convertValue(body, AuthzProbe.Plan.class);
            AuthzProbe.validate(plan);
            secrets.check((String) caller.target(name).get("site"), Db.tree(plan));
            // 期待値を変えたら、前の結果は消す
            db.update("INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    "authz:" + name, Db.tree(Map.of("plan", plan)).toString());
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(e.getMessage());
        }
        db.audit(caller.name(), "期待する権限の保存", name, null);
    }

    @PUT
    @Path("/apitest/{name}")
    public void apiPlan(@PathParam("name") String name, Map<String, Object> body) {
        caller.admin();
        caller.target(name);
        try {
            ApiProbe.validate(Db.JSON.convertValue(body, ApiProbe.Plan.class));
            secrets.check((String) caller.target(name).get("site"), Db.tree(body));
            // 呼ぶ API や期待値を変えたら、前の結果は消す
            db.update("INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    "apitest:" + name, Db.tree(Map.of("plan", body)).toString());
        } catch (IllegalArgumentException e) {
            throw new BadRequestException(e.getMessage());
        }
        db.audit(caller.name(), "試験する API の保存", name, null);
    }

    public record LoginSetting(boolean off) {}

    @GET
    @Path("/login")
    public Map<String, Object> loginSetting() {
        caller.admin();
        return Map.of("available", login.available(), "off", caller.loginOff());
    }

    /** 手元の開発でだけ使える。 */
    @POST
    @Path("/login")
    public void loginSetting(LoginSetting setting) {
        caller.admin();
        if (setting.off() && !login.available()) {
            throw new BadRequestException("ログインを外せるのは、手元モードで 127.0.0.1 だけで動かしているときです");
        }
        db.audit(caller.name(), setting.off() ? "ログインを外した" : "ログインを有効にした", null, null);
        login.set(setting.off());
    }

    @POST
    @Path("/targets/{name}")
    public void target(@PathParam("name") String name, Decision d) {
        caller.admin();
        if (d.approve()) {
            Map<String, Object> pending = caller.target(name);
            secrets.check((String) pending.get("site"), Db.tree(pending.get("config")));
        }
        if (db.update("UPDATE target SET status = ?, approved_by = ? WHERE name = ? AND status = 'PENDING'",
                d.approve() ? "ACTIVE" : "REJECTED", caller.name(), name) == 0) {
            throw new NotFoundException();
        }
        db.audit(caller.name(), d.approve() ? "対象の承認" : "対象の却下", name, null);
    }

    /** 管理者が1人の間は自己承認を許し、記録とレポートに残す。 */
    @POST
    @Path("/exclusions/{id}")
    public void exclusion(@PathParam("id") long id, Decision d) {
        caller.admin();
        Map<String, Object> row = db.first("UPDATE exclusion SET status = ?, approved_by = ?, "
                + "self_approved = (requested_by = ?) WHERE id = ? AND status IN ('PENDING', 'APPROVED') "
                + "RETURNING target, self_approved", d.approve() ? "APPROVED" : "REJECTED", caller.name(),
                caller.name(), id);
        if (row == null) {
            throw new NotFoundException();
        }
        db.audit(caller.name(), d.approve() ? "除外の承認" : "除外の却下・取り消し", (String) row.get("target"),
                "除外 " + id + (Boolean.TRUE.equals(row.get("self_approved")) ? " (自己承認)" : ""));
    }

    @GET
    @Path("/audit")
    public List<Map<String, Object>> audit() {
        caller.admin();
        return db.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500");
    }

    @GET
    @Path("/sites")
    public List<Map<String, Object>> sites() {
        caller.admin();
        return db.query("SELECT username, site FROM user_site ORDER BY username, site");
    }

    @POST
    @Path("/sites")
    public void addSite(Site s) {
        caller.freshAdmin();
        if (s.username() == null || s.username().isBlank() || s.site() == null || s.site().isBlank()) {
            throw new BadRequestException("利用者名とサイトが必要です");
        }
        db.update("INSERT INTO user_site (username, site) VALUES (?, ?) ON CONFLICT DO NOTHING", s.username(),
                s.site());
        db.audit(caller.name(), "担当サイトの追加", null, s.username() + " " + s.site());
    }

    @DELETE
    @Path("/sites/{username}/{site}")
    public void removeSite(@PathParam("username") String username, @PathParam("site") String site) {
        caller.freshAdmin();
        db.update("DELETE FROM user_site WHERE username = ? AND site = ?", username, site);
        db.audit(caller.name(), "担当サイトの削除", null, username + " " + site);
    }

    public record SiteNames(String site, List<String> names) {}

    /** サイトごとの、使える名前と今の対象が使っている名前。値は返さない。 */
    @GET
    @Path("/site-secrets")
    public List<Map<String, Object>> siteSecrets() {
        caller.admin();
        Map<String, java.util.Set<String>> used = new java.util.TreeMap<>();
        db.query("SELECT site, config::text AS config FROM target").forEach(t -> used
                .computeIfAbsent((String) t.get("site"), k -> new java.util.TreeSet<>())
                .addAll(io.quarkusdroneshop.yata.infrastructure.data.SiteSecrets.names(json((String) t.get("config")))));
        db.query("SELECT key FROM setting WHERE key LIKE 'sitesecrets:%'").forEach(s -> used.computeIfAbsent(
                ((String) s.get("key")).substring("sitesecrets:".length()), k -> new java.util.TreeSet<>()));
        List<Map<String, Object>> out = new ArrayList<>();
        used.forEach((site, names) -> out.add(Map.of("site", site, "allowed", secrets.allowed(site), "used", names)));
        return out;
    }

    @PUT
    @Path("/site-secrets")
    public void siteSecrets(SiteNames body) {
        caller.freshAdmin();
        if (body == null || body.site() == null || body.site().isBlank() || body.site().length() > 100
                || body.names() == null || body.names().size() > 100
                || !body.names().stream().allMatch(n -> n.matches("YATA_SECRET_[A-Z0-9_]{1,80}"))) {
            throw new BadRequestException("サイトと、YATA_SECRET_ で始まる名前 (100個まで) を指定します");
        }
        secrets.save(body.site().strip(), new java.util.TreeSet<>(body.names()));
        db.audit(caller.name(), "サイトの秘密の名前の割り当て", null,
                body.site().strip() + " " + String.join(", ", body.names()));
    }

    public record Upload(String name, String content) {}

    private static final java.util.regex.Pattern DEPENDENCY_FILE = java.util.regex.Pattern.compile(
            "pom\\.xml|package-lock\\.json|yarn\\.lock|pnpm-lock\\.yaml|requirements\\.txt|poetry\\.lock|go\\.mod|Cargo\\.lock"
            + "|Gemfile\\.lock|composer\\.lock|gradle\\.lockfile|[A-Za-z0-9][A-Za-z0-9._-]{0,80}\\.(cdx|spdx)\\.json");

    /** 依存関係のファイルと VEX の、登録の状況。内容は返さない。 */
    @GET
    @Path("/targets/{name}/dependencies")
    public Map<String, Object> dependencies(@PathParam("name") String name) {
        caller.admin();
        caller.target(name);
        return Map.of("files", List.copyOf(dependencyFiles(name).keySet()), "vex", setting("vex:" + name) != null,
                "openapi", setting("openapi:" + name) != null);
    }

    @PUT
    @Path("/targets/{name}/dependencies")
    public void addDependency(@PathParam("name") String name, Upload body) {
        caller.admin();
        caller.target(name);
        if (body == null || body.name() == null || body.content() == null || body.content().length() > 2_000_000
                || !DEPENDENCY_FILE.matcher(body.name()).matches()) {
            throw new BadRequestException("pom.xml などのロックファイルか、.cdx.json / .spdx.json の SBOM を指定します (2MB まで)");
        }
        Map<String, String> files = dependencyFiles(name);
        files.put(body.name(), body.content());
        if (files.size() > 10) {
            throw new BadRequestException("ファイルは10個までです");
        }
        holds.save(name, "deps:" + name, Db.tree(files).toString());
        db.audit(caller.name(), "依存関係のファイルの登録", name, body.name());
    }

    private Map<String, String> dependencyFiles(String name) {
        Map<String, String> files = new LinkedHashMap<>();
        JsonNode saved = json(setting("deps:" + name));
        if (saved != null) {
            saved.fields().forEachRemaining(e -> files.put(e.getKey(), e.getValue().asText()));
        }
        return files;
    }

    @DELETE
    @Path("/targets/{name}/dependencies")
    public void clearDependencies(@PathParam("name") String name) {
        caller.admin();
        caller.target(name);
        holds.checkRemovable(name);
        db.update("DELETE FROM setting WHERE key = ?", "deps:" + name);
        db.audit(caller.name(), "依存関係のファイルの削除", name, null);
    }

    @PUT
    @Path("/targets/{name}/openapi")
    public void openapi(@PathParam("name") String name, Upload body) {
        caller.admin();
        Map<String, Object> target = caller.target(name);
        if (!"検証".equals(target.get("environment")) || !Db.tree(target.get("config")).has("web")) {
            throw new BadRequestException("API の仕様からの試験は、画面の診断をする検証環境の対象だけです");
        }
        JsonNode document;
        try {
            document = body == null || body.content() == null || body.content().length() > 2_000_000 ? null
                    : Db.JSON.readTree(body.content());
        } catch (java.io.IOException e) {
            document = null;
        }
        if (document == null || !document.path("paths").isObject()) {
            throw new BadRequestException("OpenAPI (JSON、2MB まで) を指定します");
        }
        holds.save(name, "openapi:" + name, document.toString());
        db.audit(caller.name(), "API の仕様の登録", name, body.name());
    }

    @DELETE
    @Path("/targets/{name}/openapi")
    public void removeOpenapi(@PathParam("name") String name) {
        caller.admin();
        caller.target(name);
        holds.checkRemovable(name);
        db.update("DELETE FROM setting WHERE key = ?", "openapi:" + name);
        db.audit(caller.name(), "API の仕様の削除", name, null);
    }

    @PUT
    @Path("/targets/{name}/vex")
    public void vex(@PathParam("name") String name, Upload body) {
        caller.admin();
        caller.target(name);
        JsonNode document;
        try {
            document = body == null || body.content() == null || body.content().length() > 2_000_000 ? null
                    : Db.JSON.readTree(body.content());
        } catch (java.io.IOException e) {
            document = null;
        }
        // OpenVEX、CycloneDX、CSAF のどれか
        if (document == null || !(document.path("@context").asText().contains("openvex")
                || document.path("bomFormat").asText().equals("CycloneDX") || document.has("document"))) {
            throw new BadRequestException("OpenVEX、CycloneDX、CSAF の VEX (JSON、2MB まで) を指定します");
        }
        holds.save(name, "vex:" + name, document.toString());
        db.audit(caller.name(), "VEX の登録", name, body.name());
    }

    @DELETE
    @Path("/targets/{name}/vex")
    public void removeVex(@PathParam("name") String name) {
        caller.admin();
        caller.target(name);
        holds.checkRemovable(name);
        db.update("DELETE FROM setting WHERE key = ?", "vex:" + name);
        db.audit(caller.name(), "VEX の削除", name, null);
    }

    @POST
    @Path("/notify-test")
    public void notifyTest() {
        caller.admin();
        Map<String, Object> target = db.first("SELECT name FROM target ORDER BY name LIMIT 1");
        if (target == null) {
            throw new BadRequestException("対象がありません");
        }
        jobs.notify((String) target.get("name"), "通知の確認です", null);
        db.audit(caller.name(), "通知の確認", null, null);
    }
}
