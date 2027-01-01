package io.quarkusdroneshop.yata.infrastructure.engine;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Element;
import org.xml.sax.SAXException;

/**
 * ZAP の検査ルールの取り込み。管理者が画面で指示した時だけ、公式のリリースから取得し、
 * 一覧にある大きさとハッシュ値が一致したものだけを置き場所に置く。
 */
public final class ZapRules {

    private static final String SOURCE = "https://github.com/zaproxy/zap-extensions/releases/download/";
    private static final long MAX_SIZE = 50_000_000;

    /** 公開バージョンの1つ。 */
    public record Release(String name, String version, String file, String url, long size, String sha256) {}

    /** 画面に出す1行。installed と latest は、分からなければ null。 */
    public record Rule(String name, String installed, String latest, String file, long size, String url,
                       boolean behind) {}

    private ZapRules() {}

    public static synchronized List<Rule> status(String runner, String image, Path directory, String versionsUrl)
            throws IOException, InterruptedException {
        var listed = Commands.run(List.of(runner, "run", "--rm", "--network", "none", image, "ls", "/zap/plugin"));
        if (listed.exitCode() != 0) {
            throw new IOException("ZAP のイメージのルールを調べられません");
        }
        List<String> files = new ArrayList<>(listed.stdout().lines().toList());
        files.addAll(placed(directory));
        Map<String, String> installed = ZapAddons.latest(files);
        List<Rule> rules = new ArrayList<>();
        for (Release r : releases(download(versionsUrl))) {
            String now = installed.get(r.name());
            rules.add(new Rule(r.name(), now, r.version(), r.file(), r.size(), r.url(),
                    now == null || ZapAddons.compare(now, r.version()) < 0));
        }
        return rules;
    }

    /** 古いルールを取り込み、取り込んだファイル名を返す。すべて確かめてから置くので、失敗した時は変わらない。 */
    public static synchronized List<String> update(String runner, String image, Path directory, String versionsUrl)
            throws IOException, InterruptedException {
        List<Rule> old = status(runner, image, directory, versionsUrl).stream().filter(Rule::behind).toList();
        List<Release> releases = releases(download(versionsUrl));
        Files.createDirectories(directory);
        Map<Release, Path> checked = new java.util.LinkedHashMap<>();
        try {
            for (Release r : releases) {
                if (old.stream().anyMatch(o -> o.name().equals(r.name()))) {
                    byte[] data = download(r.url());
                    verify(r, data);
                    Path part = Files.createTempFile(directory, "download-", ".part");
                    checked.put(r, part);
                    Files.write(part, data);
                    // コンテナの利用者が読めるようにする
                    part.toFile().setReadable(true, false);
                }
            }
            for (var entry : checked.entrySet()) {
                Release r = entry.getKey();
                for (String file : placed(directory)) {
                    if (file.startsWith(r.name() + "-")) {
                        Files.delete(directory.resolve(file));
                    }
                }
                Files.move(entry.getValue(), directory.resolve(r.file()), StandardCopyOption.ATOMIC_MOVE);
            }
            return checked.keySet().stream().map(Release::file).toList();
        } finally {
            for (Path part : checked.values()) {
                Files.deleteIfExists(part);
            }
        }
    }

    private static List<String> placed(Path directory) throws IOException {
        if (!Files.isDirectory(directory)) {
            return List.of();
        }
        try (var entries = Files.list(directory)) {
            return entries.map(p -> p.getFileName().toString()).filter(n -> n.endsWith(".zap")).toList();
        }
    }

    static List<Release> releases(byte[] versionsXml) throws IOException {
        try {
            var factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            var document = factory.newDocumentBuilder().parse(new ByteArrayInputStream(versionsXml));
            List<Release> result = new ArrayList<>();
            for (String name : ZapAddons.RULE_ADDONS) {
                var entry = document.getElementsByTagName("addon_" + name);
                if (entry.getLength() != 1) {
                    throw new IOException(name + " が一覧にありません");
                }
                Element addon = (Element) entry.item(0);
                String url = text(addon, "url");
                String file = text(addon, "file");
                String hash = text(addon, "hash");
                // 取得元とファイル名を固定する。一覧の内容をそのまま信じて、別の場所には書かない
                if (!url.startsWith(SOURCE) || !url.endsWith("/" + file) || url.contains("..")
                        || !file.matches(name + "-(release|beta|alpha)-[0-9][0-9.]*\\.zap")
                        || !hash.matches("SHA-256:[0-9a-f]{64}")) {
                    throw new IOException(name + " の取得元かハッシュ値の形式が違います");
                }
                result.add(new Release(name, text(addon, "version"), file, url, Long.parseLong(text(addon, "size")),
                        hash.substring("SHA-256:".length())));
            }
            return result;
        } catch (ParserConfigurationException | SAXException | NumberFormatException e) {
            throw new IOException("一覧の形式が違います", e);
        }
    }

    private static String text(Element addon, String tag) throws IOException {
        var found = addon.getElementsByTagName(tag);
        if (found.getLength() == 0) {
            throw new IOException("一覧に " + tag + " がありません");
        }
        return found.item(0).getTextContent().strip();
    }

    static void verify(Release release, byte[] data) throws IOException {
        try {
            String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
            if (data.length != release.size() || !actual.equals(release.sha256())) {
                throw new IOException(release.file() + " の大きさかハッシュ値が一覧と違います");
            }
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] download(String url) throws IOException, InterruptedException {
        var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NORMAL).build();
        var response = client.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofMinutes(2)).build(),
                HttpResponse.BodyHandlers.ofInputStream());
        try (var body = response.body()) {
            if (response.statusCode() != 200) {
                throw new IOException("取得できません (状態コード " + response.statusCode() + ")");
            }
            byte[] data = body.readNBytes((int) MAX_SIZE + 1);
            if (data.length > MAX_SIZE) {
                throw new IOException("大きすぎます");
            }
            return data;
        }
    }
}
