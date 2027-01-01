package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 外から分かる技術の解析。応答のヘッダー、HTML、同じサイトの JavaScript を GET で読み、コンポーネントとバージョンを見つける。
 * バージョンが分かった JavaScript のコンポーネントは、Trivy で公表済みの脆弱性と照合する。別のサイトへは要求を送らない。
 */
public final class TechScan {

    public static final String ENGINE = "tech";
    private static final int MAX_PAGES = 20;
    private static final int MAX_SCRIPTS = 30;
    private static final int MAX_BYTES = 3_000_000;

    /** @param name npm のコンポーネントは npm の名前。version は分からなければ空 */
    public record Technology(String name, String version, boolean npm, String evidence) {}

    private record Signature(String name, boolean npm, Pattern pattern) {
        Signature(String name, boolean npm, String regex) {
            this(name, npm, Pattern.compile(regex));
        }
    }

    private static final String VERSION = "(\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.]+)?)";

    /** JavaScript の本文にある、バージョンを書いた目印。 */
    private static final List<Signature> SCRIPTS = List.of(
            new Signature("jquery", true, "(?:jQuery (?:JavaScript Library )?v|jquery:\\s*\")" + VERSION),
            new Signature("jquery-ui", true, "jQuery UI - v" + VERSION),
            new Signature("bootstrap", true, "Bootstrap v" + VERSION),
            new Signature("angular", true, "@license AngularJS\\s*\\*? v" + VERSION),
            new Signature("vue", true, "(?:Vue\\.js v|@vue/shared v)" + VERSION),
            new Signature("react", true, "@license React\\s*\\*?\\s*react(?:\\.production)?(?:\\.min)?\\.js[\\s\\S]{0,4000}?"
                    + "version\\s*=\\s*[\"']" + VERSION),
            new Signature("react-dom", true, "reconcilerVersion\\s*:\\s*[\"']" + VERSION),
            new Signature("lodash", true, "@license[\\s\\S]{0,200}?Lodash[\\s\\S]{0,4000}?VERSION\\s*=\\s*[\"']" + VERSION),
            new Signature("moment", true, "//! moment\\.js[\\s\\S]{0,100}?//! version : " + VERSION),
            new Signature("axios", true, "axios v" + VERSION),
            new Signature("chart.js", true, "Chart\\.js v" + VERSION),
            new Signature("d3", true, "// https://d3js\\.org v" + VERSION),
            new Signature("dompurify", true, "DOMPurify " + VERSION),
            new Signature("handlebars", true, "handlebars v" + VERSION),
            new Signature("underscore", true, "Underscore\\.js " + VERSION),
            new Signature("swiper", true, "Swiper " + VERSION),
            new Signature("htmx.org", true, "htmx[\\s\\S]{0,200}?version\\s*:\\s*[\"']" + VERSION));

    /** CDN の URL とファイル名から分かるバージョン。 */
    private static final List<Pattern> URLS = List.of(
            Pattern.compile("/npm/((?:@[a-z0-9-]+/)?[a-z0-9._-]+)@" + VERSION),
            Pattern.compile("unpkg\\.com/((?:@[a-z0-9-]+/)?[a-z0-9._-]+)@" + VERSION),
            Pattern.compile("/ajax/libs/([a-z0-9._-]+)/" + VERSION + "/"),
            Pattern.compile("/(jquery|bootstrap|angular|vue|lodash|moment|react|react-dom)[-.]" + VERSION
                    + "(?:\\.slim)?(?:\\.min)?\\.js"));

    private static final Pattern SCRIPT = Pattern.compile("(?i)<(?:script[^>]+src|link[^>]+href)\\s*=\\s*[\"']([^\"']+)[\"']");
    private static final Pattern GENERATOR = Pattern
            .compile("(?i)<meta[^>]+name\\s*=\\s*[\"']generator[\"'][^>]+content\\s*=\\s*[\"']([^\"'<>]{1,80})");
    private static final Pattern NG = Pattern.compile("ng-version=\"" + VERSION + "\"");
    private static final Map<String, String> COOKIES = Map.of("JSESSIONID", "Java (サーブレット)", "PHPSESSID", "PHP",
            "ASP.NET_SessionId", "ASP.NET", "laravel_session", "Laravel", "csrftoken", "Django", "connect.sid", "Express");

    private TechScan() {}

    /** @param pages 読む画面のパス */
    public static List<Technology> detect(String baseUrl, String ownerToken, List<String> pages)
            throws IOException, InterruptedException {
        URI base = URI.create(baseUrl);
        HttpClient client = AuthzProbe.client();
        var owner = get(client, base.resolve("/.well-known/yata-scan-allowed"));
        if (owner == null || owner.statusCode() != 200 || !owner.body().strip().equals(ownerToken)) {
            throw new IOException("対象の所有を確認できません");
        }
        Map<String, Technology> found = new LinkedHashMap<>();
        Set<String> scripts = new LinkedHashSet<>();
        Set<String> paths = new LinkedHashSet<>(List.of("/"));
        paths.addAll(pages);
        int read = 0;
        for (String path : paths) {
            if (read >= MAX_PAGES || !path.startsWith("/") || path.startsWith("//")) {
                continue;
            }
            // 状態を変えそうなパスは読まない
            if (path.matches("(?i).*(log-?out|sign-?out|delete|remove).*")) {
                continue;
            }
            URI url = base.resolve(path);
            var response = get(client, url);
            if (response == null) {
                continue;
            }
            read++;
            headers(response, path, found);
            Matcher generator = GENERATOR.matcher(response.body());
            if (generator.find()) {
                add(found, generator.group(1), "", false, path + " の meta generator");
            }
            Matcher ng = NG.matcher(response.body());
            if (ng.find()) {
                add(found, "@angular/core", ng.group(1), true, path + " の ng-version");
            }
            Matcher tag = SCRIPT.matcher(response.body());
            while (tag.find() && scripts.size() < 200) {
                try {
                    scripts.add(url.resolve(tag.group(1).strip()).toString());
                } catch (IllegalArgumentException e) {
                    // URL でないものは読み飛ばす
                }
            }
        }
        if (read == 0) {
            throw new IOException("画面を1つも読めません");
        }
        int fetched = 0;
        for (String script : scripts) {
            fromUrl(script, found);
            URI url = URI.create(script);
            if (fetched >= MAX_SCRIPTS || !same(base, url) || !url.getPath().endsWith(".js")) {
                continue;
            }
            var response = get(client, url);
            if (response == null || response.statusCode() != 200) {
                continue;
            }
            fetched++;
            fromScript(response.body(), url.getPath(), found);
        }
        return new ArrayList<>(found.values());
    }

    static void fromScript(String body, String path, Map<String, Technology> found) {
        for (Signature signature : SCRIPTS) {
            Matcher m = signature.pattern().matcher(body);
            if (m.find()) {
                add(found, signature.name(), m.group(1), signature.npm(), path + " の中のバージョンの記述");
            }
        }
    }

    static void fromUrl(String url, Map<String, Technology> found) {
        for (Pattern pattern : URLS) {
            Matcher m = pattern.matcher(url);
            if (m.find()) {
                add(found, m.group(1), m.group(2), true, "読み込みの URL " + url.split("\\?", 2)[0]);
                return;
            }
        }
    }

    private static void headers(HttpResponse<String> response, String path, Map<String, Technology> found) {
        for (String name : new String[] {"server", "x-powered-by"}) {
            response.headers().firstValue(name).ifPresent(value -> {
                String[] part = value.split("\\s", 2)[0].split("/", 2);
                if (!part[0].isBlank() && part[0].length() <= 60) {
                    add(found, part[0], part.length > 1 ? part[1] : "", false, path + " の " + name + " ヘッダー");
                }
            });
        }
        // Cookie は名前だけを見る。値は残さない
        response.headers().allValues("set-cookie").forEach(cookie -> {
            String name = cookie.split("=", 2)[0].strip();
            if (COOKIES.containsKey(name)) {
                add(found, COOKIES.get(name), "", false, "Cookie の名前 " + name);
            }
        });
    }

    private static void add(Map<String, Technology> found, String name, String version, boolean npm, String evidence) {
        String clean = name.replaceAll("[\\t\\n\\r]", " ");
        found.putIfAbsent(clean.toLowerCase(java.util.Locale.ROOT) + " " + version,
                new Technology(clean, version.replaceAll("[^0-9A-Za-z._+-]", ""), npm, evidence));
    }

    private static boolean same(URI base, URI url) {
        return base.getScheme().equals(url.getScheme()) && base.getAuthority().equals(url.getAuthority());
    }

    private static HttpResponse<String> get(HttpClient client, URI url) throws InterruptedException {
        try {
            var response = client.send(HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(15)).GET().build(),
                    HttpResponse.BodyHandlers.ofInputStream());
            try (var in = response.body()) {
                String body = new String(in.readNBytes(MAX_BYTES), StandardCharsets.UTF_8);
                return new Body(response, body);
            }
        } catch (IOException e) {
            return null;
        }
    }

    /** 本文を上限まで読んだ応答。 */
    private record Body(HttpResponse<?> source, String body) implements HttpResponse<String> {
        public int statusCode() { return source.statusCode(); }
        public HttpRequest request() { return source.request(); }
        public java.util.Optional<HttpResponse<String>> previousResponse() { return java.util.Optional.empty(); }
        public java.net.http.HttpHeaders headers() { return source.headers(); }
        public java.util.Optional<javax.net.ssl.SSLSession> sslSession() { return source.sslSession(); }
        public URI uri() { return source.uri(); }
        public HttpClient.Version version() { return source.version(); }
    }

    /**
     * 見つけた技術の結果を作る。バージョンの分かった npm のコンポーネントは Trivy で調べる。
     * subjects は「名前 タブ バージョン タブ 根拠」。
     */
    public static EngineResult result(String trivy, boolean offline, String target, List<Technology> found, String mode)
            throws IOException {
        String started = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        List<String> subjects = found.stream().map(t -> t.name() + "\t" + t.version() + "\t" + t.evidence()).toList();
        ObjectNode sbom = new ObjectMapper().createObjectNode().put("bomFormat", "CycloneDX").put("specVersion", "1.6")
                .put("version", 1);
        ArrayNode components = sbom.putArray("components");
        for (Technology t : found) {
            if (t.npm() && !t.version().isEmpty()) {
                components.addObject().put("type", "library").put("name", t.name()).put("version", t.version())
                        .put("purl", "pkg:npm/" + t.name().replace("@", "%40") + "@" + t.version());
            }
        }
        List<Finding> findings = new ArrayList<>();
        CheckResult check;
        String version = "1";
        String feed = null;
        if (components.isEmpty()) {
            check = new CheckResult("TECH-VULN", Status.NOT_RUN, "バージョンの分かるコンポーネントが見つかりません");
        } else {
            EngineResult scanned = Trivy.files(trivy, offline, target, Map.of("external.cdx.json", sbom.toString()), null,
                    mode);
            for (Finding f : scanned.findings()) {
                findings.add(Finding.of(ENGINE, "TECH-VULN", f.severity(),
                        "tech://" + f.evidence().get("component"), "画面で使うコンポーネントに公表済みの脆弱性がある", f.evidence()));
            }
            Status status = scanned.checks().get(0).status();
            check = status == Status.ERROR ? new CheckResult("TECH-VULN", Status.ERROR, scanned.checks().get(0).reason())
                    : new CheckResult("TECH-VULN", findings.isEmpty() ? Status.PASSED : Status.FAILED,
                            findings.isEmpty() ? null : findings.size() + " 件");
            version = scanned.engineVersion();
            feed = scanned.feedDate();
        }
        return new EngineResult(ENGINE, version, feed, mode, started, List.of(check), findings,
                List.of("tech:" + target), subjects);
    }

    public static EngineResult failed(String target, String mode, String reason) {
        return new EngineResult(ENGINE, "1", null, mode, OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString(),
                List.of(new CheckResult("TECH-VULN", Status.ERROR, reason)), List.of(), List.of("tech:" + target),
                List.of());
    }
}
