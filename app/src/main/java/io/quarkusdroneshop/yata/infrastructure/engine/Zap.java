package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.domain.coverage.Screens;
import io.quarkusdroneshop.yata.domain.pii.JapanesePii;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.Coverage;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.util.function.BiPredicate;
import java.util.Objects;
import java.util.HashMap;
import java.time.Duration;
import java.net.http.HttpResponse;
import java.net.http.HttpRequest;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * ZAP をコンテナで動かす安全モードの診断。能動的な攻撃はしない。
 * クリックするのはリンクだけで、フォームは送信しない。
 * 通信の記録にはパスワードが含まれるので、作業フォルダーは終わったら消す。応答の値は結果に入れない。
 */
public final class Zap {

    private static final String ENGINE = "zap";
    private static final ObjectMapper JSON = new ObjectMapper();

    /** ZAP の受動ルールの番号と、Yata の確認の対応。ここにないルールの指摘は WEB-OTHER。 */
    private static final Map<String, String> RULES = Map.ofEntries(Map.entry("10035", "WEB-HEADERS"),
            Map.entry("10038", "WEB-HEADERS"), Map.entry("10021", "WEB-HEADERS"), Map.entry("10063", "WEB-HEADERS"),
            Map.entry("10020", "WEB-CLICKJACKING"), Map.entry("10010", "WEB-COOKIE"),
            Map.entry("10011", "WEB-COOKIE"), Map.entry("10054", "WEB-COOKIE"), Map.entry("10062", "WEB-PII"),
            Map.entry("10036", "WEB-SERVER-VERSION"), Map.entry("10037", "WEB-SERVER-VERSION"),
            Map.entry("10023", "WEB-ERROR-DISPLAY"), Map.entry("90022", "WEB-ERROR-DISPLAY"),
            Map.entry("10003", "WEB-JS-LIB"),
            // 能動的な検査のルール (パスの横断、外部ファイル、XSS、SQL、コマンドの注入など)
            Map.entry("6", "WEB-INJECTION"), Map.entry("7", "WEB-INJECTION"), Map.entry("40012", "WEB-INJECTION"),
            Map.entry("40014", "WEB-INJECTION"), Map.entry("40016", "WEB-INJECTION"),
            Map.entry("40017", "WEB-INJECTION"), Map.entry("40018", "WEB-INJECTION"),
            Map.entry("40019", "WEB-INJECTION"), Map.entry("40020", "WEB-INJECTION"),
            Map.entry("40021", "WEB-INJECTION"), Map.entry("40022", "WEB-INJECTION"),
            Map.entry("40024", "WEB-INJECTION"), Map.entry("40026", "WEB-INJECTION"),
            Map.entry("40027", "WEB-INJECTION"), Map.entry("90019", "WEB-INJECTION"),
            Map.entry("90020", "WEB-INJECTION"));

    private static final Map<String, String> SUMMARIES = Map.of("WEB-HEADERS", "セキュリティヘッダーが足りない",
            "WEB-CLICKJACKING", "クリックジャッキングを防いでいない", "WEB-COOKIE", "Cookie の属性が足りない",
            "WEB-PII", "応答に個人情報らしい値がある", "WEB-SERVER-VERSION", "サーバーのバージョンが分かる",
            "WEB-ERROR-DISPLAY", "エラーの内部情報が見える", "WEB-JS-LIB", "弱点のある JavaScript コンポーネント",
            "WEB-OTHER", "その他の指摘", "WEB-INJECTION", "入力がそのまま実行や表示に使われる (注入)");

    private static final List<String> CHECKS = List.of("WEB-HEADERS", "WEB-CLICKJACKING", "WEB-COOKIE", "WEB-PII",
            "WEB-SERVER-VERSION", "WEB-ERROR-DISPLAY", "WEB-JS-LIB", "WEB-OTHER");

    private static final Pattern PASSWORD_INPUT = Pattern.compile("(?i)<input[^>]*type\\s*=\\s*[\"']password");
    private static final Pattern FORM_ACTION = Pattern.compile("(?i)<form[^>]*\\saction\\s*=\\s*[\"']([^\"'?]*)");
    private static final Pattern FORM = Pattern.compile("(?is)<form\\b([^>]{0,2000})>(.{0,20000}?)</form>");
    /** ログインの ID かパスワードを入れる欄。ユーザー名を先に入れる形も含める。 */
    private static final Pattern CREDENTIAL_INPUT = Pattern.compile("(?i)<input\\b[^>]*(?:autocomplete\\s*=\\s*[\"']username"
            + "|(?:name|id)\\s*=\\s*[\"'](?:username|user_?id|login_?id|email)[\"']|type\\s*=\\s*[\"']password)");
    private static final Pattern HREF = Pattern.compile("<a\\s[^>]*?href\\s*=\\s*([\"'])(.*?)\\1",
            Pattern.CASE_INSENSITIVE);

    /**
     * @param baseUrl        対象の URL (パスなし)
     * @param ownershipToken 対象の /.well-known/yata-scan-allowed に置く値
     * @param login          ログインしない場合は null
     * @param screens        登録した画面のパス
     * @param excludes       調べないパス (正規表現)。理由と承認者が必須
     */
    public record Config(String baseUrl, String ownershipToken, Login login, String startPath, List<String> screens,
                         List<Screens.Exclusion> excludes, Integer maxMinutes, Boolean activeScan) {

        public Config(String baseUrl, String ownershipToken, Login login, String startPath, List<String> screens,
                      List<Screens.Exclusion> excludes, Integer maxMinutes) {
            this(baseUrl, ownershipToken, login, startPath, screens, excludes, maxMinutes, false);
        }

        boolean active() {
            return Boolean.TRUE.equals(activeScan);
        }
    }

    /**
     * @param usernameEnv   利用者名を入れた環境変数の名前
     * @param loggedInText  ログイン後の画面にだけ出る文字
     * @param sessionCookie ログインの Cookie の名前。指定しないと ZAP の自動の扱いになる
     */
    public record Login(String pageUrl, String usernameEnv, String passwordEnv, String loggedInText, String checkPath,
                        String sessionCookie, String totpEnv) {

        public Login(String pageUrl, String usernameEnv, String passwordEnv, String loggedInText, String checkPath,
                     String sessionCookie) {
            this(pageUrl, usernameEnv, passwordEnv, loggedInText, checkPath, sessionCookie, null);
        }
    }

    private final String runner;
    private final String image;
    private final String network;
    private final String mode;
    private final UnaryOperator<String> env;

    /** 同じ PC の別の Yata のコンテナを消さないように、名前にどの DB の Yata かを入れる。 */
    private String owner = "local";

    public Zap owner(String value) {
        this.owner = value;
        return this;
    }

    /** 前の起動で残ったコンテナを消す。診断の途中で再起動すると残り、次の診断が失敗する。 */
    public static void removeLeftovers(String runner, String owner) throws IOException {
        if (!runner.endsWith("podman") && !runner.endsWith("docker")) {
            return;
        }
        var list = Commands.run(List.of(runner, "ps", "-aq", "--filter", "name=^yata-zap-" + owner + "-"));
        for (String id : list.stdout().split("\\s+")) {
            if (!id.isBlank()) {
                Commands.run(List.of(runner, "rm", "-f", id));
            }
        }
    }

    public Zap(String runner, String image, String network, String mode, UnaryOperator<String> env) {
        this.runner = runner;
        this.image = image;
        this.network = network == null || network.isBlank() ? null : network;
        this.mode = mode;
        this.env = env;
    }

    private ZapAddons addons = new ZapAddons("", "", "");

    public Zap addons(ZapAddons addons) {
        this.addons = addons;
        return this;
    }

    public EngineResult scan(String target, Path configFile) throws IOException {
        return scan(target, JSON.readValue(configFile.toFile(), Config.class));
    }

    public EngineResult scan(String target, Config config) throws IOException {
        return scan(target, config, step -> {});
    }

    /** ZAP の工程の開始の行と、画面に出す段階の名前。 */
    private static final Map<String, String> STEPS = Map.of("Job spider started", "リンクの巡回",
            "Job spiderAjax started", "ブラウザで巡回", "Job activeScan started", "能動的な検査", "Job spiderAjax finished", "# の画面を開く",
            "Job passiveScan-wait started", "指摘の解析", "Job report started", "結果のまとめ");

    private static final Pattern FOUND = Pattern.compile("^Job (spider|spiderAjax) found (\\d+) URLs");
    /** httplog.js が出す行。 */
    private static final Pattern REQUEST = Pattern.compile("YATA-HTTP ([A-Z]+) (/\\S{0,200}) (\\d{3})(?: (/\\S{0,200}))?");
    /** httplog.js が出す、画面の中のリンクの行。 */
    private static final Pattern LINK = Pattern.compile("YATA-LINK (/\\S{0,200}) (/\\S{0,200})");
    /** screens.js が出す行。パスだけで、値は含まない。 */
    private static final Pattern OPENED = Pattern.compile("YATA-SCREEN (/\\S{0,200})");

    public EngineResult scan(String target, Config config, Consumer<String> stage) throws IOException {
        return scan(target, config, stage, null);
    }

    /** shots を渡すと画面キャプチャを撮る (画面の値が写るので、対象の設定で指定した場合だけ渡す)。 */
    public EngineResult scan(String target, Config config, Consumer<String> stage, BiConsumer<String, byte[]> shots)
            throws IOException {
        validate(config);
        stage.accept("所有の確認");
        String startedAt = Trivy.now();
        Path work = Files.createTempDirectory("yata-zap");
        try {
            String refusal = ownership(config);
            if (refusal != null) {
                return failed(target, startedAt, refusal);
            }
            Path shared = Files.createDirectory(work.resolve("wrk"));
            // コンテナの中の利用者が書けるようにする。親のフォルダーは自分しか読めない
            Files.setPosixFilePermissions(shared, PosixFilePermissions.fromString("rwxrwxrwx"));
            JSON.writeValue(shared.resolve("plan.yaml").toFile(), plan(config));
            Map<String, Object> settings = screensConfig(config);
            settings.put("shots", shots != null);
            JSON.writeValue(shared.resolve("screens-config.json").toFile(), settings);
            for (String file : List.of("screens.js", "httplog.js")) {
                try (InputStream script = Zap.class.getResourceAsStream("/zap/" + file)) {
                    Files.copy(script, shared.resolve(file));
                }
            }
            Map<String, String> secrets = new LinkedHashMap<>();
            List<String> command = container();
            if (config.login() != null) {
                secrets.put("YATA_WEB_USER", env.apply(config.login().usernameEnv()));
                secrets.put("YATA_WEB_PASSWORD", env.apply(config.login().passwordEnv()));
                command.addAll(List.of("-e", "YATA_WEB_USER", "-e", "YATA_WEB_PASSWORD"));
                if (config.login().totpEnv() != null) {
                    secrets.put("YATA_WEB_TOTP", env.apply(config.login().totpEnv()));
                    command.addAll(List.of("-e", "YATA_WEB_TOTP"));
                }
            }
            List<Path> extra = addons.files();
            for (Path file : extra) {
                command.addAll(List.of("-v", file + ":/zap/plugin/" + file.getFileName() + ":ro"));
            }
            // 中止した場合に、このコンテナだけを消せるように名前を付ける
            String name = "yata-zap-" + owner + "-" + UUID.randomUUID();
            command.addAll(List.of("--name", name, "-v", shared + ":/zap/wrk:rw", image, "zap.sh", "-cmd", "-silent", "-host",
                    "127.0.0.1", "-port", "18090",
                    // 認証の失敗が多いと判断して、診断の途中で終了する機能を止める。ログインは Yata 側で確かめる
                    "-config", "insights.exitAuto=false", "-autorun", "/zap/wrk/plan.yaml"));
            stage.accept("診断の準備");
            // 秘密の値は環境変数で渡すので、この行には出ない
            stage.accept("> $ " + String.join(" ", command).replace(shared.toString(), "<作業フォルダー>"));
            Commands.Output output;
            try {
                // 能動的な検査は時間がかかるので、その分だけ打ち切りを延ばす
                int limit = 10 + (config.active() && config.maxMinutes() != null ? config.maxMinutes() * 2 : 0);
                output = Commands.run(command, secrets, line -> {
                    STEPS.forEach((start, step) -> {
                        if (line.startsWith(start)) {
                            stage.accept(step);
                        }
                    });
                    Matcher sent = REQUEST.matcher(line);
                    if (sent.find()) {
                        stage.accept("> " + sent.group(1) + " " + Screens.normalize(sent.group(2)) + " → "
                                + sent.group(3) + (sent.group(4) == null ? "" : " ← " + Screens.normalize(sent.group(4))));
                    } else if (LINK.matcher(line).find()) {
                        Matcher link = LINK.matcher(line);
                        link.find();
                        stage.accept("> リンク " + Screens.normalize(link.group(1)) + " ⇒ " + Screens.normalize(link.group(2)));
                    } else if (line.startsWith("Job ") && !line.contains(" set ")) {
                        stage.accept("> " + line);
                    }
                    Matcher found = FOUND.matcher(line);
                    if (found.find()) {
                        stage.accept("> " + (found.group(1).equals("spider") ? "リンクの巡回" : "ブラウザでの巡回")
                                + "で " + found.group(2) + " 件の URL を見つけました");
                    }
                    Matcher shown = OPENED.matcher(line);
                    if (shown.find()) {
                        stage.accept("> 画面を開きました " + shown.group(1));
                    }
                }, limit);
            } finally {
                boolean interrupted = Thread.interrupted();
                if (interrupted) {
                    Commands.run(List.of(runner, "rm", "-f", name));
                    Thread.currentThread().interrupt();
                }
            }
            Path report = shared.resolve("report.json");
            Path traffic = shared.resolve("traffic.har");
            Path screens = shared.resolve("screens.json");
            if (!output.stdout().contains("Automation plan succeeded") || !Files.exists(report)
                    || !Files.exists(traffic) || !Files.exists(screens)) {
                // 原因を追えるように、ジョブの失敗の行を出す。作業フォルダーは消えるため
                output.stdout().lines().filter(l -> l.startsWith("Job ") && !l.contains(" set "))
                        .forEach(System.err::println);
                return failed(target, startedAt, "ZAP の実行が完了しませんでした (終了コード " + output.exitCode() + ")");
            }
            var created = Commands.run(List.of(runner, "image", "inspect", "--format", "{{json .Created}}", image));
            String feedDate = created.exitCode() == 0
                    ? OffsetDateTime.parse(JSON.readTree(created.stdout()).asText()).truncatedTo(ChronoUnit.SECONDS)
                            .toString()
                    : null;
            if (addons.checks()) {
                // ルールの日付は、イメージの作成日ではなく、最新だと確かめた日時にする
                var listed = Commands.run(List.of(runner, "run", "--rm", "--network", "none", image, "ls", "/zap/plugin"));
                List<String> installed = new ArrayList<>(listed.stdout().lines().toList());
                extra.forEach(p -> installed.add(p.getFileName().toString()));
                String confirmed = addons.confirmedAt(installed, line -> stage.accept(line.startsWith("! ") ? line : "> " + line));
                if (confirmed != null) {
                    feedDate = confirmed;
                }
            }
            if (addons.checksImage()) {
                var digests = Commands.run(List.of(runner, "image", "inspect", "--format", "{{json .RepoDigests}}", image));
                if (digests.exitCode() == 0) {
                    String notice = addons.newerImage(digests.stdout(), line -> stage.accept("> " + line));
                    if (notice != null) {
                        stage.accept("! " + notice);
                    }
                }
            }
            JsonNode opened = JSON.readTree(screens.toFile());
            if (!opened.path("error").isNull()) {
                return failed(target, startedAt, "ブラウザで画面を開けませんでした");
            }
            if (shots != null) {
                for (JsonNode shot : opened.path("shots")) {
                    Path image = shared.resolve("shot-" + shot.path(1).asText().replaceAll("\\D", "") + ".png");
                    if (Files.isRegularFile(image, LinkOption.NOFOLLOW_LINKS) && Files.size(image) <= 5_000_000) {
                        shots.accept(Screens.normalize(shot.path(0).asText()), Files.readAllBytes(image));
                    }
                }
            }
            return parse(config, JSON.readTree(report.toFile()), JSON.readTree(traffic.toFile()), opened, target,
                    mode, startedAt, feedDate, new Anonymous(config)::reads);
        } catch (IOException e) {
            return failed(target, startedAt, "ZAP を実行できません: " + e.getClass().getSimpleName());
        } finally {
            try (var files = Files.walk(work)) {
                for (Path p : files.sorted(Comparator.reverseOrder()).toList()) {
                    Files.delete(p);
                }
            }
        }
    }

    private List<String> container() {
        List<String> command = new ArrayList<>(List.of(runner, "run", "--rm"));
        if (network != null) {
            command.addAll(List.of("--network", network));
        }
        return command;
    }

    void validate(Config c) {
        URI base = URI.create(c.baseUrl());
        require(base.getScheme() != null && base.getScheme().matches("https?") && base.getHost() != null
                && base.getRawPath().isEmpty() && base.getRawQuery() == null && base.getUserInfo() == null,
                "baseUrl は http(s)://ホスト:ポート の形にします");
        require(c.ownershipToken() != null && c.ownershipToken().length() >= 8, "ownershipToken は8文字以上にします");
        for (Screens.Exclusion e : c.excludes() == null ? List.<Screens.Exclusion>of() : c.excludes()) {
            require(e.pattern() != null && e.reason() != null && !e.reason().isBlank() && e.approvedBy() != null
                    && !e.approvedBy().isBlank(), "除外には pattern、reason、approvedBy が必要です");
            Pattern.compile(e.pattern());
        }
        Login login = c.login();
        if (login != null) {
            require(login.pageUrl() != null && login.loggedInText() != null && !login.loggedInText().isBlank()
                    && login.checkPath() != null, "login には pageUrl、loggedInText、checkPath が必要です");
            require(login.sessionCookie() == null || login.sessionCookie().matches("[A-Za-z0-9_.-]+"),
                    "sessionCookie の名前が不正です");
            require(login.usernameEnv() != null && env.apply(login.usernameEnv()) != null
                    && login.passwordEnv() != null && env.apply(login.passwordEnv()) != null
                    && (login.totpEnv() == null || env.apply(login.totpEnv()) != null),
                    "ログインの利用者名とパスワードの環境変数がありません");
        }
    }

    /** 診断するのと同じネットワークから、印のファイルを確かめる。リダイレクトは追わない。 */
    private String ownership(Config c) throws IOException {
        List<String> command = container();
        command.addAll(List.of("--entrypoint", "curl", image, "-s", "--max-time", "15", "--proto", "=http,https",
                "-w", "\n%{http_code} %{remote_ip}", c.baseUrl() + "/.well-known/yata-scan-allowed"));
        String out = Commands.run(command).stdout();
        int last = out.lastIndexOf('\n');
        String[] status = last < 0 ? new String[0] : out.substring(last + 1).split(" ");
        if (status.length != 2 || !status[0].equals("200")) {
            return "対象の印のファイルを読めません";
        }
        if (status[1].startsWith("169.254.") || status[1].toLowerCase().startsWith("fe80")) {
            return "対象がリンクローカルのアドレスです";
        }
        return out.substring(0, last).trim().equals(c.ownershipToken()) ? null : "対象の印のファイルの値が違います";
    }

    /** ZAP の Automation Framework の計画。JSON は YAML としても読める。 */
    static Map<String, Object> plan(Config c) {
        String base = c.baseUrl();
        String start = base + (c.startPath() == null ? "/" : c.startPath());
        int minutes = c.maxMinutes() == null ? 5 : c.maxMinutes();
        Map<String, Object> context = new LinkedHashMap<>();
        context.put("name", "target");
        context.put("urls", List.of(base));
        context.put("includePaths", List.of(Pattern.quote(base) + "(/.*)?"));
        List<String> excluded = new ArrayList<>((c.excludes() == null ? List.<Screens.Exclusion>of() : c.excludes())
                .stream().map(e -> Pattern.quote(base) + "(?:" + e.pattern() + ")(\\?.*)?").toList());
        if (c.active()) {
            // ログアウトには、指定がなくても攻撃の要求を送らない
            excluded.add(Pattern.quote(base) + ".*(?i:log-?out|sign-?out).*");
        }
        context.put("excludePaths", excluded);
        Login login = c.login();
        if (login != null) {
            context.put("authentication", Map.of("method", "browser",
                    "parameters", Map.of("loginPageUrl", login.pageUrl(), "loginPageWait", 3,
                            "browserId", "firefox-headless"),
                    "verification", Map.of("method", "poll", "loggedInRegex", Pattern.quote(login.loggedInText()),
                            "pollFrequency", 60, "pollUnits", "requests", "pollUrl", base + login.checkPath())));
            context.put("sessionManagement", login.sessionCookie() == null ? Map.of("method", "cookie")
                    : Map.of("method", "headers", "parameters",
                            Map.of("Cookie", login.sessionCookie() + "={%cookie:" + login.sessionCookie() + "%}")));
            Map<String, Object> credentials = new LinkedHashMap<>(
                    Map.of("username", "${YATA_WEB_USER}", "password", "${YATA_WEB_PASSWORD}"));
            if (login.totpEnv() != null) {
                credentials.put("totp", Map.of("secret", "${YATA_WEB_TOTP}"));
            }
            context.put("users", List.of(Map.of("name", "scan", "credentials", credentials)));
        }
        Map<String, Object> crawl = new LinkedHashMap<>(Map.of("context", "target", "url", start,
                "maxDuration", minutes));
        if (login != null) {
            crawl.put("user", "scan");
        }
        Map<String, Object> spider = new LinkedHashMap<>(crawl);
        spider.putAll(Map.of("processForm", false, "postForm", false, "logoutAvoidance", true));
        Map<String, Object> ajax = new LinkedHashMap<>(crawl);
        // ボタンは押さない。リンクだけをたどる
        ajax.putAll(Map.of("clickDefaultElems", false, "elements", List.of("a"), "inScopeOnly", true,
                "browserId", "firefox-headless", "numberOfBrowsers", 1));
        Map<String, Object> result = Map.of("env", Map.of("contexts", List.of(context),
                        "parameters", Map.of("failOnError", true, "progressToStdout", true)),
                "jobs", jobs(c,
                        job("passiveScan-config", Map.of("scanOnlyInScope", true, "maxAlertsPerRule", 50)),
                        job("script", Map.of("action", "add", "type", "httpsender", "engine", "Graal.js",
                                "name", "yata-log", "source", "/zap/wrk/httplog.js")),
                        job("script", Map.of("action", "enable", "type", "httpsender", "name", "yata-log")),
                        job("spider", spider), job("spiderAjax", ajax),
                        job("script", Map.of("action", "add", "type", "standalone", "engine", "Graal.js",
                                "name", "yata-screens", "source", "/zap/wrk/screens.js")),
                        job("script", Map.of("action", "run", "type", "standalone", "name", "yata-screens")),
                        job("passiveScan-wait", Map.of("maxDuration", minutes)),
                        job("report", Map.of("template", "traditional-json", "reportDir", "/zap/wrk",
                                "reportFile", "report.json")),
                        job("export", Map.of("type", "har", "source", "all", "context", "target",
                                "fileName", "/zap/wrk/traffic.har"))));
        return result;
    }

    /** 能動的な検査は、画面をたどった後、受動的な検査を待つ前に入れる。 */
    private static List<Object> jobs(Config c, Object... usual) {
        List<Object> jobs = new ArrayList<>(List.of(usual));
        if (c.active()) {
            Map<String, Object> scan = new LinkedHashMap<>(Map.of("context", "target",
                    "maxScanDurationInMins", c.maxMinutes() == null ? 5 : c.maxMinutes()));
            if (c.login() != null) {
                scan.put("user", "scan");
            }
            int at = 0;
            while (!"passiveScan-wait".equals(((Map<?, ?>) jobs.get(at)).get("type"))) {
                at++;
            }
            jobs.add(at, job("activeScan", scan));
        }
        return jobs;
    }

    private static Map<String, Object> screensConfig(Config c) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("baseUrl", c.baseUrl());
        config.put("startPath", c.startPath() == null ? "/" : c.startPath());
        config.put("screens", c.screens() == null ? List.of() : c.screens());
        config.put("excludes", (c.excludes() == null ? List.<Screens.Exclusion>of() : c.excludes()).stream()
                .map(Screens.Exclusion::pattern).toList());
        config.put("loginPageUrl", c.login() == null ? null : c.login().pageUrl());
        return config;
    }

    private static Map<String, Object> job(String type, Map<String, Object> parameters) {
        return Map.of("type", type, "parameters", parameters);
    }

    /** 認可サーバーへ送るときに指定した戻り先 (redirect_uri) のパス。 */
    private static Set<String> callbacks(JsonNode har) {
        Set<String> found = new HashSet<>();
        Pattern redirect = Pattern.compile("[?&]redirect_uri=([^&]+)");
        for (JsonNode entry : har.path("log").path("entries")) {
            for (JsonNode header : entry.path("response").path("headers")) {
                Matcher m = redirect.matcher(header.path("value").asText());
                if (header.path("name").asText().equalsIgnoreCase("location") && m.find()) {
                    try {
                        String path = URI.create(java.net.URLDecoder.decode(m.group(1),
                                java.nio.charset.StandardCharsets.UTF_8)).getPath();
                        if (path != null && !path.isEmpty()) {
                            found.add(path);
                        }
                    } catch (IllegalArgumentException e) {
                        // 読めない戻り先は、ふつうの画面として数える
                    }
                }
            }
        }
        return found;
    }

    /** ログインの画面の URL から同じサイトの転送をたどり、認可サーバー (別のサイト) へ送るパスを返す。 */
    private static Set<String> entrances(URI base, String loginPath, JsonNode har) {
        Set<String> found = new HashSet<>();
        if (loginPath == null) {
            return found;
        }
        Set<String> chain = new HashSet<>(Set.of(loginPath.isEmpty() ? "/" : loginPath));
        boolean grown = true;
        while (grown) {
            grown = false;
            for (JsonNode entry : har.path("log").path("entries")) {
                URI url = local(base, base, entry.path("request").path("url").asText());
                if (url == null || !chain.contains(url.getPath()) || entry.path("response").path("status").asInt() / 100 != 3) {
                    continue;
                }
                for (JsonNode header : entry.path("response").path("headers")) {
                    if (!header.path("name").asText().equalsIgnoreCase("location")) {
                        continue;
                    }
                    String location = header.path("value").asText();
                    URI to = local(base, url, location);
                    if (to != null) {
                        grown |= chain.add(to.getPath());
                    } else if (location.contains("response_type=code")) {
                        found.add(url.getPath());
                    }
                }
            }
        }
        return found;
    }

    /** @param opened ブラウザで開いた # の画面 (screens.js の出力) */
    static EngineResult parse(Config c, JsonNode report, JsonNode har, JsonNode opened, String target, String mode,
                              String startedAt, String feedDate) {
        return parse(c, report, har, opened, target, mode, startedAt, feedDate, (url, value) -> true);
    }

    /**
     * @param exposed 個人情報らしい値を、ログインせずに読めるか (読めるか分からない場合も true)。
     *                ログインで守られた画面の個人情報は指摘にしない。ログインがない対象では使わない
     */
    static EngineResult parse(Config c, JsonNode report, JsonNode har, JsonNode opened, String target, String mode,
                              String startedAt, String feedDate, BiPredicate<URI, String> exposed) {
        URI base = URI.create(c.baseUrl());
        String loginPath = c.login() == null ? null : URI.create(c.login().pageUrl()).getPath();
        List<Screens.Visit> visits = new ArrayList<>();
        List<String> linked = new ArrayList<>();
        List<String[]> edges = new ArrayList<>();
        boolean loggedIn = false;
        // 日本の個人情報らしい値。画面ごとに、種類と件数だけを持つ
        Map<String, Finding> personal = new LinkedHashMap<>();
        // 認可サーバーへ送るだけの入口 (/login など) は画面ではない
        Set<String> entrances = entrances(base, loginPath, har);
        // ZAP は転送をたどった先の応答を、元のアドレスの記録にすることがある。別のサイトのログイン画面は、対象の結果にしない
        Set<String> elsewhere = new HashSet<>();
        Set<String> loginSites = loginSites(base, c.login() == null ? null : c.login().pageUrl(), entrances, har);
        for (JsonNode entry : har.path("log").path("entries")) {
            String received = entry.path("response").path("content").path("text").asText();
            if (isLoginOfAnotherSite(base, received) || isFormToLoginSite(loginSites, received)) {
                elsewhere.add(entry.path("request").path("url").asText().split("\\?", 2)[0]);
                continue;
            }
            URI url = local(base, base, entry.path("request").path("url").asText());
            if (url == null || !entry.path("request").path("method").asText().equals("GET")) {
                continue;
            }
            JsonNode response = entry.path("response");
            int status = response.path("status").asInt();
            // 応答のない項目は、記録の木の枝だけのもの。OpenID Connect の戻り先は画面ではない
            if (status == 0 || isLoginCallback(url)) {
                continue;
            }
            String type = response.path("content").path("mimeType").asText();
            String body = response.path("content").path("text").asText("");
            boolean page = type.startsWith("text/html") && (status / 100 == 2 || status / 100 == 5);
            Screens.State state = page ? Screens.State.SEEN : Screens.State.OTHER;
            if (status == 401 || status == 403) {
                state = Screens.State.REFUSED;
            }
            // ログインの入口そのものは画面ではない
            if (status / 100 == 3 && loginPath != null && !url.getPath().equals(loginPath)) {
                for (JsonNode header : response.path("headers")) {
                    if (!header.path("name").asText().equalsIgnoreCase("location")) {
                        continue;
                    }
                    // ログインへの移動は、その画面を見られなかったことを意味する。
                    // 認可サーバー (別のサイト) へ直接移る場合も含む
                    String location = header.path("value").asText();
                    URI to = local(base, url, location);
                    if (to == null ? location.contains("response_type=code")
                            : to.getPath().equals(loginPath) || entrances.contains(to.getPath())) {
                        state = Screens.State.REFUSED;
                    }
                }
            }
            // robots.txt や画像などは画面に数えない
            if (!isAsset(url.getPath()) && !(state != Screens.State.SEEN && entrances.contains(url.getPath()))) {
                visits.add(new Screens.Visit(url.getPath(), state));
            }
            if (status / 100 == 2 && (type.startsWith("text/") || type.startsWith("application/json"))) {
                List<JapanesePii.Hit> hits = JapanesePii.find(body);
                if (!hits.isEmpty() && c.login() != null && !exposed.test(url, null)) {
                    hits = List.of();
                }
                for (JapanesePii.Hit hit : hits) {
                    Finding f = Finding.of(ENGINE, "WEB-PII", hit.severity(), "web://" + Screens.normalize(url.getPath()),
                            "応答に日本の個人情報らしい値がある (" + hit.kind() + ")",
                            Map.of("component", "jp " + hit.kind(), "count", hit.count()));
                    personal.putIfAbsent(f.fingerprint(), f);
                }
            }
            if (page) {
                loggedIn |= c.login() != null && body.contains(c.login().loggedInText());
                Matcher m = HREF.matcher(body);
                while (m.find()) {
                    String href = m.group(2).replace("&amp;", "&");
                    // # で切り替わる画面は、通信に残らないので、表示できたか分からない。調べられなかった画面に数える
                    if (href.startsWith("#") && href.length() > 1) {
                        linked.add(url.getPath() + href);
                        edges.add(new String[] {url.getPath(), url.getPath() + href});
                        continue;
                    }
                    URI link = local(base, url, href);
                    if (link != null && !isAsset(link.getPath())) {
                        linked.add(link.getPath());
                        edges.add(new String[] {url.getPath(), link.getPath()});
                    }
                }
            }
        }
        if (visits.stream().noneMatch(v -> v.state() == Screens.State.SEEN)) {
            return failed(target, startedAt, "1つも画面を調べられませんでした", mode);
        }
        if (c.login() != null && !loggedIn) {
            return failed(target, startedAt, "ログイン後にだけ出る文字を確認できません", mode);
        }
        for (JsonNode screen : opened.path("screens")) {
            visits.add(new Screens.Visit(screen.path("path").asText(),
                    screen.path("shown").asBoolean() ? Screens.State.SEEN : Screens.State.REFUSED));
        }
        linked.removeIf(entrances::contains);
        // ログインの入口と戻り先は、通るだけで中身がない。中身を見られなかったときは、登録してあっても画面に数えない
        Set<String> passing = new HashSet<>(entrances);
        passing.addAll(callbacks(har));
        visits.stream().filter(v -> v.state() == Screens.State.SEEN).forEach(v -> passing.remove(v.path()));
        visits.removeIf(v -> passing.contains(v.path()));
        List<String> registered = (c.screens() == null ? List.<String>of() : c.screens()).stream()
                .filter(p -> !passing.contains(p)).toList();
        Coverage coverage = Screens.coverage(visits, linked, registered,
                c.excludes() == null ? List.of() : c.excludes());

        for (JsonNode link : opened.path("links")) {
            edges.add(new String[] {link.path(0).asText(), link.path(1).asText()});
        }

        Map<String, Finding> findings = new LinkedHashMap<>(personal);
        for (JsonNode site : report.path("site")) {
            for (JsonNode alert : site.path("alerts")) {
                int risk = alert.path("riskcode").asInt();
                if (risk == 0) {
                    continue; // 参考情報は取り込まない
                }
                String rule = alert.path("pluginid").asText();
                String check = RULES.getOrDefault(rule, "WEB-OTHER");
                String severity = risk >= 3 ? "HIGH" : risk == 2 ? "MEDIUM" : "LOW";
                for (JsonNode instance : alert.path("instances")) {
                    URI url = local(base, base, instance.path("uri").asText());
                    if (url == null || elsewhere.contains(instance.path("uri").asText().split("\\?", 2)[0])) {
                        continue;
                    }
                    // 証拠の文字列には値が入るので、ログインなしで読めるかの確認だけに使い、結果には入れない。クエリも捨てる
                    if (check.equals("WEB-PII") && c.login() != null
                            && !exposed.test(url, instance.path("evidence").asText(""))) {
                        continue;
                    }
                    // Cookie の指摘は、どの Cookie かが分からないと直せないので、名前だけを残す
                    String name = check.equals("WEB-COOKIE") ? instance.path("param").asText("") : "";
                    Finding f = Finding.of(ENGINE, check, severity, "web://" + Screens.normalize(url.getPath()),
                            SUMMARIES.get(check), Map.of("component", name.isEmpty() ? rule : rule + " " + name,
                                    "rule", alert.path("name").asText()));
                    findings.putIfAbsent(f.fingerprint(), f);
                }
            }
        }
        List<String> checked = new ArrayList<>(CHECKS);
        if (c.active()) {
            checked.add("WEB-INJECTION");
        }
        List<CheckResult> checks = checked.stream()
                .map(id -> new CheckResult(id, findings.values().stream().anyMatch(f -> f.checkId().equals(id))
                        ? Status.FAILED : Status.PASSED, null))
                .toList();
        Set<String> scope = new TreeSet<>();
        visits.stream().filter(v -> v.state() == Screens.State.SEEN)
                .forEach(v -> scope.add("screen:" + Screens.normalize(v.path())));
        Map<String, Set<String>> screens = new TreeMap<>();
        scope.forEach(s -> screens.put(s.substring("screen:".length()), new TreeSet<>()));
        coverage.missed().forEach(p -> screens.putIfAbsent(p, new TreeSet<>()));
        for (String[] edge : edges) {
            String from = Screens.normalize(edge[0]);
            String to = Screens.normalize(edge[1]);
            if (screens.containsKey(from) && screens.containsKey(to) && !from.equals(to)) {
                screens.get(from).add(to);
            }
        }
        coverage = new Coverage(coverage.examined(), coverage.total(), coverage.missed(), coverage.excluded(),
                screens.entrySet().stream().map(e -> new Coverage.Screen(e.getKey(),
                        scope.contains("screen:" + e.getKey()), List.copyOf(e.getValue()))).toList());
        return new EngineResult(ENGINE, report.path("@version").asText("unknown"), feedDate, mode, startedAt, checks,
                List.copyOf(findings.values()), List.copyOf(scope), List.of(), coverage);
    }

    /** ログインせずに GET で開いて、個人情報らしい値が返るかを確かめる。応答は残さない。 */
    private static final class Anonymous {

        private final String loginPath;
        private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5)).build();
        private final Map<String, Boolean> seen = new HashMap<>();

        Anonymous(Config c) {
            loginPath = c.login() == null ? null : URI.create(c.login().pageUrl()).getPath();
        }

        boolean reads(URI url, String value) {
            return seen.computeIfAbsent(url + "\n" + value, k -> read(url, value, 3));
        }

        private boolean read(URI url, String value, int hops) {
            try {
                var response = http.send(HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(10)).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                int status = response.statusCode();
                if (status == 401 || status == 403 || status == 404) {
                    return false;
                }
                if (status / 100 == 3) {
                    URI to = url.resolve(response.headers().firstValue("location").orElse(""));
                    // ログインの画面や別のサイトへ送られるのは、守られている
                    return Objects.equals(to.getAuthority(), url.getAuthority()) && !to.getPath().equals(loginPath)
                            && (hops == 0 || read(to, value, hops - 1));
                }
                if (status / 100 != 2) {
                    return true;
                }
                return !JapanesePii.find(response.body()).isEmpty()
                        || value != null && !value.isEmpty() && response.body().contains(value);
            } catch (IOException | IllegalArgumentException e) {
                // 確かめられないときは、指摘を残す
                return true;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return true;
            }
        }
    }

    private static boolean isLoginCallback(URI url) {
        String query = url.getRawQuery();
        return query != null && query.matches("(.*&)?code=.*") && query.matches("(.*&)?state=.*");
    }

    private static boolean isAsset(String path) {
        return path.matches("(?i).*\\.(js|css|png|jpe?g|gif|svg|ico|woff2?|map|json|xml|txt)$");
    }

    /** ログインの入口から転送された、別のサイト。 */
    private static Set<String> loginSites(URI base, String pageUrl, Set<String> entrances, JsonNode har) {
        Set<String> sites = new HashSet<>();
        if (pageUrl == null) {
            return sites;
        }
        URI page = URI.create(pageUrl);
        if (local(base, base, pageUrl) == null && page.getAuthority() != null) {
            sites.add(page.getAuthority());
        }
        for (JsonNode entry : har.path("log").path("entries")) {
            URI url = local(base, base, entry.path("request").path("url").asText());
            if (url == null || entry.path("response").path("status").asInt() / 100 != 3) {
                continue;
            }
            for (JsonNode header : entry.path("response").path("headers")) {
                String location = header.path("value").asText();
                if (!header.path("name").asText().equalsIgnoreCase("location") || local(base, url, location) != null
                        || !(location.contains("response_type=code") || entrances.contains(url.getPath())
                        || url.getPath().equals(page.getPath()) && !page.getPath().equals("/"))) {
                    continue;
                }
                try {
                    String authority = URI.create(location.split("\\?", 2)[0]).getAuthority();
                    if (authority != null) {
                        sites.add(authority);
                    }
                } catch (IllegalArgumentException e) {
                    // 読めない転送先は使わない
                }
            }
        }
        return sites;
    }

    /** ログインの転送先へ ID かパスワードを送るフォームがある画面。ログアウトのフォームだけなら、対象の画面。 */
    private static boolean isFormToLoginSite(Set<String> sites, String body) {
        if (sites.isEmpty()) {
            return false;
        }
        Matcher form = FORM.matcher(body);
        while (form.find()) {
            Matcher action = FORM_ACTION.matcher("<form" + form.group(1) + ">");
            if (!action.find() || !CREDENTIAL_INPUT.matcher(form.group(2)).find()) {
                continue;
            }
            String target = action.group(1).replace("&amp;", "&");
            if (sites.stream().anyMatch(s -> target.matches("(?i)https?://" + Pattern.quote(s) + "(/.*)?"))) {
                return true;
            }
        }
        return false;
    }

    /** 対象と同じサイトの URL だけを返す。 */
    /** パスワードの入力欄があり、送り先が別のサイトである画面。 */
    private static boolean isLoginOfAnotherSite(URI base, String body) {
        if (!PASSWORD_INPUT.matcher(body).find()) {
            return false;
        }
        Matcher form = FORM_ACTION.matcher(body);
        while (form.find()) {
            String action = form.group(1).replace("&amp;", "&");
            if (action.matches("(?i)https?://.*") && local(base, base, action) == null) {
                return true;
            }
        }
        return false;
    }

    private static URI local(URI base, URI from, String text) {
        try {
            URI url = from.resolve(text.trim().split("#", 2)[0]);
            if (url.getHost() == null || !url.getScheme().equals(base.getScheme())
                    || !url.getHost().equalsIgnoreCase(base.getHost()) || url.getPort() != base.getPort()
                    || url.getPath() == null) {
                return null;
            }
            // 相対でない空のパスは "/" とする
            return url.getPath().isEmpty() ? url.resolve("/") : url;
        } catch (IllegalArgumentException | NullPointerException e) {
            return null;
        }
    }

    private EngineResult failed(String target, String startedAt, String reason) {
        return failed(target, startedAt, reason, mode);
    }

    private static EngineResult failed(String target, String startedAt, String reason, String mode) {
        List<CheckResult> checks = CHECKS.stream().map(id -> new CheckResult(id, Status.ERROR, reason)).toList();
        return new EngineResult(ENGINE, "unknown", null, mode, startedAt, checks, List.of(), List.of("web:" + target),
                List.of());
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException(message);
        }
    }
}
