package io.quarkusdroneshop.yata.infrastructure.run;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkusdroneshop.yata.domain.coverage.Crawl;
import io.quarkusdroneshop.yata.domain.schedule.Cycle;
import io.quarkusdroneshop.yata.domain.verdict.Carry;
import io.quarkusdroneshop.yata.domain.verdict.Kind;
import io.quarkusdroneshop.yata.domain.verdict.Verdict;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.data.FixNotices;
import io.quarkusdroneshop.yata.infrastructure.data.Permissions;
import io.quarkusdroneshop.yata.model.EngineResult;
import jakarta.enterprise.context.ApplicationScoped;
import java.time.temporal.ChronoUnit;
import java.time.format.DateTimeFormatter;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.Date;
import java.sql.SQLException;
import java.time.DayOfWeek;
import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/**
 * 待っている実行を1件ずつ動かす。順番に1件だけなので、同じサイトの診断は重ならない。
 * 定期実行の時刻もここで確かめる。
 */
@ApplicationScoped
public class JobRunner {

    private static final Logger LOG = Logger.getLogger(JobRunner.class);

    private final Db db;
    private final Engines engines;
    private final Evaluator evaluator;
    private volatile Thread worker;
    private volatile boolean running;

    private static final java.util.regex.Pattern REQUEST = java.util.regex.Pattern
            .compile("(?m)^\\S+ (GET|POST|PUT|DELETE|PATCH) (/\\S*) → (\\d{3})(?: ← \\S+)?$");

    @jakarta.inject.Inject
    FixNotices fixes;

    @ConfigProperty(name = "yata.webhook-url")
    Optional<String> webhook;
    @ConfigProperty(name = "yata.mode")
    String mode;
    @ConfigProperty(name = "yata.public-url")
    String publicUrl;

    JobRunner(Db db, Engines engines, Evaluator evaluator) {
        this.db = db;
        this.engines = engines;
        this.evaluator = evaluator;
    }

    public void start() {
        db.schema();
        engines.removeLeftovers();
        // 前の起動の途中で終わった実行は、失敗にする
        db.update("UPDATE job SET status = 'FAILED', message = '再起動で中断しました', finished_at = now() "
                + "WHERE status = 'RUNNING'");
        worker = new Thread(this::loop, "yata-jobs");
        worker.setDaemon(true);
        worker.start();
    }

    @jakarta.inject.Inject
    io.quarkusdroneshop.yata.infrastructure.data.Retention retention;

    private void loop() {
        while (true) {
            try {
                if (!db.stopped()) {
                    schedules(LocalDateTime.now());
                    purge(java.time.LocalDate.now());
                    Map<String, Object> job = db.first("UPDATE job SET status = 'RUNNING', started_at = now() "
                            + "WHERE id = (SELECT id FROM job WHERE status = 'QUEUED' ORDER BY id LIMIT 1) "
                            + "RETURNING id, target, requested_by, scope");
                    if (job != null) {
                        execute((Long) job.get("id"), (String) job.get("target"), (String) job.get("requested_by"),
                                (String) job.get("scope"));
                        continue;
                    }
                }
                Thread.sleep(2000);
            } catch (InterruptedException e) {
                // 緊急停止の割り込み。次の周回を続ける
            } catch (RuntimeException | Error e) {
                LOG.error("定期の処理に失敗しました", e);
                try {
                    Thread.sleep(10000);
                } catch (InterruptedException ignored) {
                    // 続ける
                }
            }
        }
    }

    private void execute(long id, String target, String by, String scope) {
        running = true;
        boolean partsOnly = "parts".equals(scope);
        try {
            Map<String, Object> row = db.first("SELECT config, ownership_token, approved_by, environment FROM target "
                    + "WHERE name = ? AND status = 'ACTIVE'", target);
            if (row == null) {
                finish(id, "FAILED", "対象が承認されていません", null);
                return;
            }
            JsonNode config = Db.tree(row.get("config"));
            // 能動的な検査は、検証環境の診断だけ。巡回では行わない
            if (config.path("web") instanceof ObjectNode web
                    && (!"検証".equals(row.get("environment")) || "crawl".equals(scope))) {
                web.remove("activeScan");
            }
            if ("crawl".equals(scope)) {
                crawl(id, target, config, row);
                return;
            }
            // 呼ぶ API を保存してある検証環境の対象は、API の試験も一緒に行う
            if ("検証".equals(row.get("environment")) && config.has("web")) {
                Map<String, Object> saved = db.first("SELECT value FROM setting WHERE key = ?", "apitest:" + target);
                if (saved != null) {
                    JsonNode plan = Db.JSON.readTree((String) saved.get("value")).path("plan");
                    if (!plan.path("apis").isEmpty()) {
                        ((ObjectNode) config).set("api", plan);
                    }
                }
            }
            // 負荷中の確認は、頼まれた1回だけ
            Map<String, Object> load = partsOnly ? null : db.first("DELETE FROM setting WHERE key = ? RETURNING value", "underload:" + target);
            if (load != null && config.has("api")) {
                ((ObjectNode) config).putObject("underLoad").put("minutes", Integer.parseInt((String) load.get("value")));
            }
            // Kafka の読んでよい人の定義があれば、ACL と突き合わせる
            if (config.has("kafka")) {
                Map<String, Object> expected = db.first("SELECT value FROM setting WHERE key = ?", "kafkaexpect:" + target);
                if (expected != null) {
                    ((ObjectNode) config).set("kafkaExpect", Db.JSON.readTree((String) expected.get("value")));
                }
            }
            // 権限の表を確定してある対象は、そのバージョンを期待値にする
            Permissions.apply(db, target, config);
            // MCP のツールの定義を承認してあれば、比べる
            if (config.has("mcp")) {
                Map<String, Object> pins = db.first("SELECT value FROM setting WHERE key = ?", "mcppin:" + target);
                if (pins != null) {
                    ((ObjectNode) config.path("mcp")).set("pins", Db.JSON.readTree((String) pins.get("value")));
                }
            }
            // 登録した VEX は、コンポーネントと依存関係の検査に使う
            Map<String, Object> vex = db.first("SELECT value FROM setting WHERE key = ?", "vex:" + target);
            if (vex != null) {
                ((ObjectNode) config).set("vex", Db.JSON.readTree((String) vex.get("value")));
            }
            // コンポーネントの検査だけの回は、ほかの確認の結果を前の回から持ち越す
            List<EngineResult> carried = List.of();
            JsonNode scanned = config;
            if (partsOnly) {
                Map<String, Object> previous = db.first("SELECT results FROM run WHERE target = ? AND mode = ? "
                        + "ORDER BY id DESC LIMIT 1", target, mode);
                if (previous == null || !config.has("image")) {
                    progress(id, "> 前の結果かイメージがないので、すべて診断します");
                } else {
                    Set<String> configured = new HashSet<>();
                    config.fieldNames().forEachRemaining(configured::add);
                    carried = Carry.of(Db.JSON.convertValue(Db.tree(previous.get("results")),
                            new com.fasterxml.jackson.core.type.TypeReference<List<EngineResult>>() {}), configured);
                    ObjectNode only = Db.JSON.createObjectNode();
                    only.set("image", config.get("image"));
                    if (config.has("vex")) {
                        only.set("vex", config.get("vex"));
                    }
                    scanned = only;
                }
            }
            Map<String, byte[]> shots = new LinkedHashMap<>();
            Map<String, String> sboms = new LinkedHashMap<>();
            List<EngineResult> results = engines.run(target, scanned, (String) row.get("ownership_token"),
                    (String) row.get("approved_by"), stage -> {
                        // 「! 」で始まる行は、通知にも出す。同じ文は一度だけ
                        if (stage.startsWith("! ")) {
                            String notice = stage.substring(2);
                            if (db.first("SELECT 1 FROM notification WHERE message = ?", notice) == null) {
                                notify(target, notice, null);
                            }
                            progress(id, "> " + notice);
                        } else {
                            progress(id, stage);
                        }
                    },
                    // 検証環境でなければ撮らない
                    "検証".equals(row.get("environment")) ? (path, png) -> shots.putIfAbsent(path, png) : null,
                    db::stopped, sboms::put);
            // 取り込んだ外部の検査の結果も、判定に入れる
            List<EngineResult> all = new ArrayList<>(results);
            boolean os = false;
            for (String kind : new String[] {"openscap", "rhacs", "sarif"}) {
                Map<String, Object> imported = db.first("SELECT value FROM setting WHERE key = ?",
                        "import:" + kind + ":" + target);
                if (imported != null) {
                    all.add(Db.JSON.readValue((String) imported.get("value"), EngineResult.class));
                    os |= kind.equals("openscap");
                }
            }
            Map<String, Object> deps = db.first("SELECT value FROM setting WHERE key = ?", "deps:" + target);
            if (deps != null) {
                progress(id, "依存関係のファイルの検査");
                Map<String, String> files = Db.JSON.readValue((String) deps.get("value"),
                        new com.fasterxml.jackson.core.type.TypeReference<LinkedHashMap<String, String>>() {});
                all.add(engines.dependencies(target, files, config));
            }
            // 登録した API の仕様があれば、検証環境の画面の対象だけで試す
            Map<String, Object> spec = db.first("SELECT value FROM setting WHERE key = ?", "openapi:" + target);
            if (!partsOnly && spec != null && "検証".equals(row.get("environment")) && config.has("web")) {
                progress(id, "API の仕様からの試験");
                Map<String, Object> saved = db.first("SELECT value FROM setting WHERE key = ?", "apitest:" + target);
                all.add(engines.specification(config, (String) row.get("ownership_token"),
                        Db.JSON.readTree((String) spec.get("value")),
                        saved == null ? null : Db.JSON.readTree((String) saved.get("value")).path("plan")));
            }
            // 今回調べた分は、前の回から持ち越さない
            Set<String> fresh = new HashSet<>();
            all.forEach(r -> fresh.add(r.engine()));
            carried = carried.stream().filter(r -> !fresh.contains(r.engine())).toList();
            if (db.stopped()) {
                finish(id, "STOPPED", "緊急停止しました", null);
                return;
            }
            progress(id, "判定");
            Set<Kind> kinds = EnumSet.noneOf(Kind.class);
            for (Kind kind : Kind.values()) {
                if (config.has(kind.name().toLowerCase())) {
                    kinds.add(kind);
                }
            }
            if (os) {
                kinds.add(Kind.OS);
            }
            Integer before = coverage(target);
            Set<String> reachBefore = reached(target);
            Evaluator.Evaluation evaluation = evaluator.evaluate(target, kinds, all, carried);
            // 通知と件数は、持ち越した分も合わせて数える
            all.addAll(carried);
            // 画面キャプチャは、対象ごとに最新の1回分だけ残す
            if (carried.isEmpty()) {
                db.update("DELETE FROM screenshot WHERE run_id IN (SELECT id FROM run WHERE target = ?)", target);
            } else {
                db.update("UPDATE screenshot SET run_id = ? WHERE run_id IN (SELECT id FROM run WHERE target = ?)",
                        evaluation.run(), target);
            }
            shots.forEach((path, png) -> db.update("INSERT INTO screenshot (run_id, path, png) VALUES (?, ?, ?)",
                    evaluation.run(), path, png));
            sboms.forEach((format, value) -> db.update("INSERT INTO sbom (run_id, format, value) VALUES (?, ?, ?)",
                    evaluation.run(), format, value));
            finish(id, "DONE", null, evaluation.run());
            notifyOf(target, evaluation, before, all);
            notifyWidened(target, evaluation.run(), reachBefore, all);
            long still = fixes.stillPresent(target,
                    (String) db.first("SELECT mode FROM run WHERE id = ?", evaluation.run()).get("mode"),
                    evaluation.run());
            if (still > 0) {
                notify(target, target + ": 修正の連絡があった指摘のうち " + still + " 件が直っていません", evaluation.run());
            }
        } catch (IOException | SQLException | RuntimeException e) {
            boolean stopped = db.stopped();
            // 例外の文は画面に出るので、長さを限る
            String message = String.valueOf(e.getMessage());
            finish(id, stopped ? "STOPPED" : "FAILED",
                    stopped ? "緊急停止しました" : message.substring(0, Math.min(300, message.length())), null);
            if (!stopped) {
                notify(target, target + ": 実行に失敗しました", null);
            }
        } finally {
            running = false;
            Thread.interrupted();
        }
    }

    /** 画面をたどり、前に見えた画面と比べる。診断の結果は残さない。 */
    private void crawl(long id, String target, JsonNode config, Map<String, Object> row) throws IOException {
        if (!config.has("web")) {
            finish(id, "FAILED", "画面のある対象ではありません", null);
            return;
        }
        EngineResult result = engines.crawl(target, config, (String) row.get("ownership_token"),
                (String) row.get("approved_by"), stage -> progress(id, stage.startsWith("! ") ? "> " + stage.substring(2)
                        : stage));
        if (db.stopped()) {
            finish(id, "STOPPED", "緊急停止しました", null);
            return;
        }
        if (result.coverage() == null || result.coverage().total() == 0) {
            finish(id, "FAILED", "画面をたどれませんでした", null);
            notify(target, target + ": 実行に失敗しました", null);
            return;
        }
        // 前の巡回と比べる。初めてなら、直近の診断と比べる
        List<String> before = null;
        Integer beforePercent = null;
        Map<String, Object> saved = db.first("SELECT value FROM setting WHERE key = ?", "crawl:" + target);
        if (saved != null) {
            JsonNode last = Db.JSON.readTree((String) saved.get("value"));
            before = new ArrayList<>();
            for (JsonNode s : last.path("screens")) {
                before.add(s.asText());
            }
            beforePercent = last.path("percent").asInt();
        } else {
            Map<String, Object> run = db.first("SELECT results FROM run WHERE target = ? AND mode = ? "
                    + "ORDER BY id DESC LIMIT 1", target, mode);
            if (run != null) {
                for (JsonNode r : Db.tree(run.get("results"))) {
                    if ("zap".equals(r.path("engine").asText())) {
                        before = new ArrayList<>();
                        for (JsonNode s : r.path("scope")) {
                            before.add(s.asText());
                        }
                        beforePercent = coverage(target);
                    }
                }
            }
        }
        // 要求の記録から、API の仕様にない呼び出しと、前は成功して今回は失敗した操作を拾う
        Set<String> succeeded = new java.util.TreeSet<>();
        Set<String> failed = new java.util.TreeSet<>();
        Set<String> requested = new java.util.TreeSet<>();
        String log = (String) db.first("SELECT log FROM job WHERE id = ?", id).get("log");
        REQUEST.matcher(log == null ? "" : log).results().forEach(m -> {
            String request = m.group(1) + " " + m.group(2);
            requested.add(request);
            (Integer.parseInt(m.group(3)) < 400 ? succeeded : failed).add(request);
        });
        List<String> broken = new ArrayList<>();
        if (saved != null) {
            for (JsonNode s : Db.JSON.readTree((String) saved.get("value")).path("succeeded")) {
                if (failed.contains(s.asText()) && !succeeded.contains(s.asText())) {
                    broken.add(s.asText());
                }
            }
        }
        List<String> undefined = List.of();
        Map<String, Object> spec = db.first("SELECT value FROM setting WHERE key = ?", "openapi:" + target);
        if (spec != null) {
            List<String> defined = new ArrayList<>();
            Db.JSON.readTree((String) spec.get("value")).path("paths").properties().forEach(path ->
                    path.getValue().fieldNames().forEachRemaining(method ->
                            defined.add(method.toUpperCase(java.util.Locale.ROOT) + " " + path.getKey())));
            undefined = Crawl.undefined(requested, defined);
        }
        Crawl crawl = Crawl.compare(before, beforePercent, result.scope(), result.coverage().examined(),
                result.coverage().total());
        ObjectNode next = Db.JSON.createObjectNode().put("percent", crawl.percent());
        result.scope().forEach(next.putArray("screens")::add);
        succeeded.forEach(next.putArray("succeeded")::add);
        db.update("INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                "crawl:" + target, next.toString());
        ObjectNode detail = Db.JSON.createObjectNode().put("percent", crawl.percent())
                .put("examined", result.coverage().examined()).put("total", result.coverage().total());
        result.scope().forEach(detail.putArray("screens")::add);
        Crawl.only(result.scope(), before).forEach(detail.putArray("added")::add);
        Crawl.only(before == null ? List.of() : before, before == null ? null : result.scope())
                .forEach(detail.putArray("removed")::add);
        result.coverage().missed().forEach(detail.putArray("missed")::add);
        broken.forEach(detail.putArray("broken")::add);
        undefined.forEach(detail.putArray("undefined")::add);
        db.update("UPDATE job SET crawl = ?::jsonb WHERE id = ?", detail.toString(), id);
        String summary = crawl.summary() + (undefined.isEmpty() ? "" : "、仕様にない API " + undefined.size())
                + (broken.isEmpty() ? "" : "、失敗するようになった操作 " + broken.size());
        finish(id, "DONE", summary, null);
        if (crawl.notable() || !undefined.isEmpty() || !broken.isEmpty()) {
            notify(target, target + ": " + summary, null);
        }
    }

    private void finish(long id, String status, String message, Long run) {
        Thread.interrupted();
        db.update("UPDATE job SET status = ?, message = ?, run_id = ?, stage = NULL, finished_at = now() "
                + "WHERE id = ?", status, message, run, id);
    }

    /** 緊急停止。待っている実行を取り消し、動いている診断を止める。 */
    public void stop() {
        db.update("UPDATE job SET status = 'STOPPED', message = '緊急停止しました', finished_at = now() "
                + "WHERE status = 'QUEUED'");
        Thread thread = worker;
        if (thread != null && running) {
            thread.interrupt();
        }
    }

    /** 自動の削除を有効にした場合だけ、1日1回消す。 */
    private void purge(java.time.LocalDate today) {
        if (db.first("SELECT 1 AS x FROM setting a, setting b WHERE a.key = 'retention' AND b.key = 'retention.auto'") == null
                || db.first("SELECT 1 AS x FROM setting WHERE key = 'retention.last' AND value = ?",
                        today.toString()) != null) {
            return;
        }
        db.update("INSERT INTO setting (key, value) VALUES ('retention.last', ?) "
                + "ON CONFLICT (key) DO UPDATE SET value = excluded.value", today.toString());
        db.audit("system", "保持期間を過ぎた記録の自動の削除", null, retention.run());
    }

    private void schedules(LocalDateTime now) {
        for (Map<String, Object> s : db.query("SELECT id, target, weekday, time, last_date, scope FROM schedule "
                + "WHERE enabled")) {
            Integer day = (Integer) s.get("weekday");
            Cycle cycle = new Cycle(day == null ? null : DayOfWeek.of(day), LocalTime.parse((String) s.get("time")));
            String last = (String) s.get("last_date");
            Cycle.State state = cycle.state(now, last == null ? null : LocalDate.parse(last));
            if (state == Cycle.State.WAIT) {
                continue;
            }
            db.update("UPDATE schedule SET last_date = ? WHERE id = ?", Date.valueOf(now.toLocalDate()), s.get("id"));
            String target = (String) s.get("target");
            if (state == Cycle.State.DUE) {
                // すべての診断が待っていれば、コンポーネントの検査は足さない。コンポーネントの検査だけが待っていても、すべての診断は足す
                db.update("INSERT INTO job (target, requested_by, status, scope) SELECT ?, '定期実行', 'QUEUED', ? "
                        + "WHERE NOT EXISTS (SELECT 1 FROM job WHERE target = ? AND status IN ('QUEUED', 'RUNNING') "
                        + "AND scope IN ('all', ?))", target, s.get("scope"), target, s.get("scope"));
            } else if (last != null) {
                notify(target, target + ": 定期実行を見送りました", null);
            }
        }
    }

    private Integer coverage(String target) {
        Map<String, Object> row = db.first("SELECT results FROM run WHERE target = ? ORDER BY id DESC LIMIT 1", target);
        if (row == null) {
            return null;
        }
        for (JsonNode result : Db.tree(row.get("results"))) {
            JsonNode c = result.path("coverage");
            if (c.path("total").asInt() > 0) {
                return c.path("examined").asInt() * 100 / c.path("total").asInt();
            }
        }
        return null;
    }

    /** 直前の診断で届いた組。到達の一覧がない場合は null。 */
    private Set<String> reached(String target) {
        Map<String, Object> row = db.first("SELECT results FROM run WHERE target = ? ORDER BY id DESC LIMIT 1", target);
        if (row == null) {
            return null;
        }
        Set<String> out = new HashSet<>();
        boolean listed = false;
        for (JsonNode result : Db.tree(row.get("results"))) {
            for (JsonNode c : result.path("reach")) {
                listed = true;
                String cell = c.path("resource").asText() + "\n" + c.path("role").asText();
                if (c.path("read").asBoolean()) {
                    out.add(cell + "\nread");
                }
                if (c.path("write").asBoolean()) {
                    out.add(cell + "\nwrite");
                }
            }
        }
        return listed ? out : null;
    }

    /** 前回より届く範囲が増えたら、件数だけを知らせる。合否とは別。 */
    private void notifyWidened(String target, Long run, Set<String> before, List<EngineResult> results) {
        if (before == null) {
            return;
        }
        long gained = results.stream().flatMap(r -> r.reach().stream()).mapToLong(c -> {
            String cell = c.resource() + "\n" + c.role();
            return (Boolean.TRUE.equals(c.read()) && !before.contains(cell + "\nread") ? 1 : 0)
                    + (Boolean.TRUE.equals(c.write()) && !before.contains(cell + "\nwrite") ? 1 : 0);
        }).sum();
        if (gained > 0) {
            notify(target, target + ": 前回より届く範囲が " + gained + " 件増えました", run);
        }
    }

    /** 通知には件数とリンクだけを書く。 */
    private void notifyOf(String target, Evaluator.Evaluation evaluation, Integer before, List<EngineResult> results) {
        Verdict verdict = evaluation.saved().verdict();
        Integer now = results.stream().map(EngineResult::coverage).filter(Objects::nonNull)
                .filter(c -> c.total() > 0).map(c -> c.examined() * 100 / c.total()).findFirst().orElse(null);
        boolean dropped = now != null && (now < 90 || before != null && before - now >= 5);
        if (verdict.outcome() == Verdict.Outcome.PASS || verdict.outcome() == Verdict.Outcome.REFERENCE_OK) {
            if (!dropped) {
                return;
            }
        }
        notify(target, target + ": " + verdict.outcome().label() + " 高 " + verdict.severityCounts().get("HIGH")
                + " / 中 " + verdict.severityCounts().get("MEDIUM") + " / 低 " + verdict.severityCounts().get("LOW")
                + (dropped ? " (調べた画面 " + now + "%)" : ""), evaluation.run());
    }

    public void notify(String target, String message, Long run) {
        db.update("INSERT INTO notification (target, message, run_id) VALUES (?, ?, ?)", target, message, run);
        webhook.filter(u -> !u.isBlank()).ifPresent(url -> send(url, "Yata " + message + " " + publicUrl
                + (run == null ? "" : "/#runs/" + run)));
    }

    private void send(String url, String text) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(Db.JSON.writeValueAsString(Map.of("text", text))))
                    .build();
            try (HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()) {
                int status = client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
                if (status >= 300) {
                    LOG.warnf("通知を送れません (状態 %d)", status);
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            // 送り先の URL には秘密が含まれるので、記録に出さない
            LOG.warn("通知を送れません: " + e.getClass().getSimpleName());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
    /** "> " で始まる通知は記録だけに足し、ほかは段階も変える。 */
    private void progress(long job, String message) {
        boolean detail = message.startsWith("> ");
        String line = LocalTime.now().truncatedTo(ChronoUnit.SECONDS).format(DateTimeFormatter.ofPattern("HH:mm:ss"))
                + " " + (detail ? message.substring(2) : message + " を開始");
        // 長くなりすぎないように、新しい方の 40,000 字だけを残す
        db.update("UPDATE job SET log = right(log || ?, 40000), stage = COALESCE(?, stage) WHERE id = ?", line + "\n",
                detail ? null : message, job);
    }
}
