package io.quarkusdroneshop.yata.infrastructure.engine;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/**
 * ZAP の検査ルールのアドオン。置き場所にあるものをコンテナに足し、入っているバージョンが公開バージョンの最新かを確かめる。
 * ルールの日付は「最新だと最後に確かめた日時」にする。取得は {@link ZapRules} だけが行う。
 */
public final class ZapAddons {

    /** 安全モードで指摘を出すルール。 */
    static final List<String> RULE_ADDONS = List.of("pscanrules", "retire");
    private static final Pattern FILE = Pattern.compile("([A-Za-z0-9]+)-(?:release|beta|alpha)-([0-9][0-9.]*)\\.zap");

    private final Path directory;
    private final String versionsUrl;
    private final String releaseUrl;

    /** 空文字のものは使わない。releaseUrl は、使うイメージのタグの情報 (Docker Hub の API)。 */
    public ZapAddons(String directory, String versionsUrl, String releaseUrl) {
        this.releaseUrl = releaseUrl == null ? "" : releaseUrl;
        this.directory = directory == null || directory.isBlank() ? null : Path.of(directory).toAbsolutePath();
        this.versionsUrl = versionsUrl == null ? "" : versionsUrl;
    }

    /** コンテナに読み取り専用で足すファイル。 */
    List<Path> files() throws IOException {
        if (directory == null || !Files.isDirectory(directory)) {
            return List.of();
        }
        try (var entries = Files.list(directory)) {
            return entries.filter(p -> FILE.matcher(p.getFileName().toString()).matches()).sorted().toList();
        }
    }

    boolean checks() {
        return directory != null && !versionsUrl.isBlank();
    }

    boolean checksImage() {
        return !releaseUrl.isBlank();
    }

    /** 公開されているイメージが手元と違えば、知らせる文を返す。同じ場合と確かめられない場合は null。 */
    String newerImage(String repoDigests, java.util.function.Consumer<String> log) {
        try {
            String published = publishedDigest(fetch(releaseUrl));
            if (repoDigests.contains(published)) {
                log.accept("ZAP 本体のイメージは公開バージョンと同じです");
                return null;
            }
            return "ZAP 本体に新しいイメージがあります (" + published.substring(0, 19) + ")。取得はしていません";
        } catch (IOException | IllegalArgumentException e) {
            log.accept("ZAP 本体の新しいバージョンを確かめられませんでした: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return null;
    }

    static String publishedDigest(byte[] tagJson) throws IOException {
        String digest = new tools.jackson.databind.ObjectMapper().readTree(tagJson).path("digest").asText("");
        if (!digest.matches("sha256:[0-9a-f]{64}")) {
            throw new IOException("公開バージョンの情報の形式が違います");
        }
        return digest;
    }

    private static byte[] fetch(String url) throws IOException, InterruptedException {
        var response = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build().send(
                HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(20)).build(),
                HttpResponse.BodyHandlers.ofByteArray());
        if (response.statusCode() != 200) {
            throw new IOException("状態コード " + response.statusCode());
        }
        return response.body();
    }

    /**
     * 公開バージョンと比べ、最新なら今の日時を記録して返す。新しいバージョンがある場合と一覧を読めない場合は、
     * 同じバージョンの組で前に確かめた日時を返す。一度も確かめていなければ null。
     */
    String confirmedAt(Collection<String> installedFiles, java.util.function.Consumer<String> log) throws IOException {
        Map<String, String> installed = latest(installedFiles);
        Path record = directory.resolve("confirmed.txt");
        try {
            byte[] list = fetch(versionsUrl);
            List<String> behind = behind(installed, list);
            if (behind.isEmpty()) {
                String now = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
                Files.createDirectories(directory);
                Files.writeString(record, now + " " + installed + "\n");
                log.accept("検査ルールは公開バージョンの最新です " + installed);
                return now;
            }
            log.accept("! ZAP の検査ルールに新しいバージョンがあります (" + String.join(", ", behind) + ")。取得はしていません");
        } catch (IOException | IllegalArgumentException e) {
            log.accept("公開バージョンの一覧を読めませんでした: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (Files.exists(record)) {
            String[] saved = Files.readString(record).strip().split(" ", 2);
            if (saved.length == 2 && saved[1].equals(installed.toString())) {
                return saved[0];
            }
        }
        return null;
    }

    /** ファイル名の一覧から、ルールのアドオンごとの一番新しいバージョンを選ぶ。 */
    static Map<String, String> latest(Collection<String> files) {
        Map<String, String> result = new TreeMap<>();
        for (String file : files) {
            Matcher m = FILE.matcher(file);
            if (m.matches() && RULE_ADDONS.contains(m.group(1))) {
                result.merge(m.group(1), m.group(2), (a, b) -> compare(a, b) >= 0 ? a : b);
            }
        }
        return result;
    }

    /** 公開バージョンより古いもの。一覧にないもの、入っていないものがあれば例外。 */
    static List<String> behind(Map<String, String> installed, byte[] versionsXml) throws IOException {
        try {
            var factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            var document = factory.newDocumentBuilder().parse(new ByteArrayInputStream(versionsXml));
            List<String> result = new ArrayList<>();
            for (String name : RULE_ADDONS) {
                NodeList entry = document.getElementsByTagName("addon_" + name);
                if (entry.getLength() != 1 || !installed.containsKey(name)) {
                    throw new IOException(name + " のバージョンを確かめられません");
                }
                String published = ((Element) entry.item(0)).getElementsByTagName("version").item(0)
                        .getTextContent().strip();
                if (compare(installed.get(name), published) < 0) {
                    result.add(name + " " + installed.get(name) + " → " + published);
                }
            }
            return result;
        } catch (ParserConfigurationException | SAXException e) {
            throw new IOException("一覧の形式が違います", e);
        }
    }

    static int compare(String a, String b) {
        String[] x = a.split("\\.");
        String[] y = b.split("\\.");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            int c = new BigInteger(i < x.length ? x[i] : "0").compareTo(new BigInteger(i < y.length ? y[i] : "0"));
            if (c != 0) {
                return c;
            }
        }
        return 0;
    }
}
