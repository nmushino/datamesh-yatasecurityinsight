package io.quarkusdroneshop.yata.infrastructure.run;

import io.quarkusdroneshop.yata.model.Status;
import io.quarkusdroneshop.yata.model.CheckResult;
import com.fasterxml.jackson.databind.JsonNode;
import io.quarkusdroneshop.yata.domain.coverage.Screens;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.engine.ApiProbe;
import io.quarkusdroneshop.yata.infrastructure.engine.ApiScan;
import io.quarkusdroneshop.yata.infrastructure.engine.Cosign;
import io.quarkusdroneshop.yata.infrastructure.engine.IcebergScan;
import io.quarkusdroneshop.yata.domain.permission.Definition;
import io.quarkusdroneshop.yata.infrastructure.engine.KafkaMatrix;
import io.quarkusdroneshop.yata.infrastructure.engine.KafkaProbe;
import io.quarkusdroneshop.yata.infrastructure.engine.LoadGuard;
import io.quarkusdroneshop.yata.infrastructure.engine.McpScan;
import io.quarkusdroneshop.yata.infrastructure.engine.PostgresScan;
import io.quarkusdroneshop.yata.infrastructure.engine.TechScan;
import io.quarkusdroneshop.yata.infrastructure.engine.Trivy;
import io.quarkusdroneshop.yata.infrastructure.engine.Zap;
import io.quarkusdroneshop.yata.model.EngineResult;
import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/** 登録した対象の設定に従って、エンジンを順番に動かす。 */
@ApplicationScoped
public class Engines {

    @ConfigProperty(name = "yata.mode")
    String mode;
    @ConfigProperty(name = "yata.trivy.command")
    String trivy;
    @ConfigProperty(name = "yata.trivy.offline")
    boolean offline;
    @ConfigProperty(name = "yata.cosign.command")
    String cosign;
    @ConfigProperty(name = "yata.cosign.transparency-log")
    boolean transparencyLog;
    @ConfigProperty(name = "yata.zap.runner")
    String runner;
    @ConfigProperty(name = "yata.zap.image")
    String zapImage;
    @ConfigProperty(name = "yata.zap.network")
    Optional<String> network;
    @ConfigProperty(name = "yata.zap.addons-dir")
    Optional<String> addonsDir;
    @ConfigProperty(name = "yata.zap.versions-url")
    Optional<String> versionsUrl;
    @ConfigProperty(name = "yata.zap.release-url")
    Optional<String> releaseUrl;
    @ConfigProperty(name = "yata.files-dir")
    String filesDir;
    @ConfigProperty(name = "yata.kafka.classpath")
    String kafkaClasspath;
    @ConfigProperty(name = "quarkus.datasource.jdbc.url")
    String databaseUrl;

    private String owner() {
        return Integer.toHexString(databaseUrl.hashCode());
    }

    public void removeLeftovers() {
        try {
            Zap.removeLeftovers(runner, owner());
        } catch (IOException e) {
            org.jboss.logging.Logger.getLogger(Engines.class).warn("残ったコンテナを消せませんでした", e);
        }
    }

    /**
     * @param config 対象の設定。web、image、kafka のうち、あるものを実行する
     * @param token  対象に置く所有確認の値
     * @param stage  いま何をしているかの通知先
     */
    public List<EngineResult> run(String target, JsonNode config, String token, String approvedBy,
                                  Consumer<String> stage, BiConsumer<String, byte[]> shots,
                                  BooleanSupplier stop, BiConsumer<String, String> sbom) throws IOException {
        List<EngineResult> results = new ArrayList<>();
        JsonNode web = config.get("web");
        if (web != null) {
            results.add(new Zap(runner, zapImage, network.orElse(null), mode, System::getenv)
                    .owner(owner()).addons(new io.quarkusdroneshop.yata.infrastructure.engine.ZapAddons(addonsDir.orElse(""),
                            versionsUrl.orElse(""), releaseUrl.orElse("")))
                    .scan(target, web(web, token, approvedBy), stage,
                            web.path("screenshots").asBoolean() ? shots : null));
        }
        if (web != null && !web.has("login") && sentToLogin(web)) {
            String reason = "ログインが必要な対象ですが、ログインの設定がありません。ログインの画面より先は調べていません";
            stage.accept("! " + target + ": " + reason);
            results.add(new EngineResult("login", "1", null, mode,
                    java.time.OffsetDateTime.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString(),
                    List.of(new CheckResult("WEB-LOGIN", Status.ERROR, reason)), List.of(), List.of(), List.of()));
        }
        if (web != null) {
            stage.accept("使われている技術の解析");
            List<String> pages = new ArrayList<>();
            web.path("screens").forEach(s -> pages.add(s.asText()));
            try {
                results.add(TechScan.result(trivy, offline, target,
                        TechScan.detect(web.path("baseUrl").asText(), token, pages), mode));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("技術の解析を中断しました");
            } catch (IOException | IllegalArgumentException e) {
                results.add(TechScan.failed(target, mode, e.getMessage()));
            }
        }
        JsonNode repo = config.get("repo");
        if (repo != null) {
            stage.accept("Git リポジトリの解析");
            String env = repo.path("tokenEnv").asText("");
            results.add(Trivy.repository(trivy, offline, target, repo.path("url").asText(),
                    env.isEmpty() ? null : System.getenv(env), mode));
        }
        JsonNode api = config.get("api");
        if (api != null && web != null) {
            stage.accept("API の試験");
            try {
                results.add(ApiScan.run(web.path("baseUrl").asText(), token,
                        Db.JSON.convertValue(api, ApiProbe.Plan.class), System::getenv, mode));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("API の試験を中断しました");
            }
        }
        if (api != null && web != null && config.has("underLoad")) {
            stage.accept("負荷中の確認");
            try {
                results.add(LoadGuard.run(web.path("baseUrl").asText(), token,
                        Db.JSON.convertValue(api, ApiProbe.Plan.class), System::getenv, mode,
                        config.path("underLoad").path("minutes").asInt(1), stop));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("負荷中の確認を中断しました");
            }
        }
        JsonNode mcp = config.get("mcp");
        if (mcp != null) {
            stage.accept("MCP の試験");
            try {
                results.add(McpScan.run(Db.JSON.convertValue(mcp, McpScan.Config.class), token, System::getenv, mode));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("MCP の試験を中断しました");
            }
        }
        JsonNode postgres = config.get("postgres");
        if (postgres != null) {
            stage.accept("Postgres の試験");
            results.add(PostgresScan.run(Db.JSON.convertValue(postgres, PostgresScan.Config.class), token,
                    System::getenv, mode));
        }
        JsonNode iceberg = config.get("iceberg");
        if (iceberg != null) {
            stage.accept("Iceberg の試験");
            try {
                results.add(IcebergScan.run(Db.JSON.convertValue(iceberg, IcebergScan.Config.class), token,
                        System::getenv, mode));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("Iceberg の試験を中断しました");
            }
        }
        JsonNode image = config.get("image");
        if (image != null) {
            stage.accept("コンポーネントの検査");
            String ref = image.path("ref").asText();
            Path vex = vex(config);
            try {
                results.add(Trivy.scan(trivy, offline, target, ref, null, mode, vex, sbom));
            } finally {
                if (vex != null) {
                    java.nio.file.Files.deleteIfExists(vex);
                }
            }
            if (image.hasNonNull("publicKey")) {
                stage.accept("署名の確認");
                results.add(Cosign.verify(cosign, target, ref, file(image.path("publicKey").asText()),
                        transparencyLog, mode));
            }
        }
        JsonNode kafka = config.get("kafka");
        if (kafka != null) {
            stage.accept("Kafka の試験");
            results.add(KafkaProbe.run(kafkaClasspath, file(kafka.path("configFile").asText())));
            if (config.has("kafkaExpect")) {
                stage.accept("Kafka の ACL の突き合わせ");
                results.add(KafkaMatrix.run(kafkaClasspath, file(kafka.path("configFile").asText()),
                        Db.JSON.convertValue(config.get("kafkaExpect"), Definition.class), mode));
            }
        }
        return results;
    }

    public EngineResult specification(JsonNode config, String token, JsonNode spec, JsonNode plan) throws IOException {
        try {
            return io.quarkusdroneshop.yata.infrastructure.engine.SpecScan.run(config.path("web").path("baseUrl").asText(),
                    token, spec, plan == null || plan.isEmpty() ? null : Db.JSON.convertValue(plan, ApiProbe.Plan.class),
                    System::getenv, mode);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("API の仕様からの試験を中断しました");
        }
    }

    /** 依存関係のファイルを調べる。 */
    public EngineResult dependencies(String target, java.util.Map<String, String> files, JsonNode config)
            throws IOException {
        Path vex = vex(config);
        try {
            return Trivy.files(trivy, offline, target, files, vex, mode);
        } finally {
            if (vex != null) {
                java.nio.file.Files.deleteIfExists(vex);
            }
        }
    }

    private static Path vex(JsonNode config) throws IOException {
        if (!config.has("vex")) {
            return null;
        }
        Path file = java.nio.file.Files.createTempFile("yata-vex", ".json");
        java.nio.file.Files.writeString(file, config.get("vex").toString());
        return file;
    }

    /** 画面をたどるだけ。結果は合否にも指摘にも使わない。 */
    public EngineResult crawl(String target, JsonNode config, String token, String approvedBy, Consumer<String> stage)
            throws IOException {
        return new Zap(runner, zapImage, network.orElse(null), mode, System::getenv)
                .owner(owner()).addons(new io.quarkusdroneshop.yata.infrastructure.engine.ZapAddons(addonsDir.orElse(""),
                        versionsUrl.orElse(""), releaseUrl.orElse("")))
                .scan(target, web(config.get("web"), token, approvedBy), stage, null);
    }

    /** 管理者がサーバーに置いたファイルだけを読む。 */
    private Path file(String name) {
        return Path.of(filesDir).resolve(Targets.fileName(name)).toAbsolutePath();
    }

    private static Zap.Config web(JsonNode web, String token, String approvedBy) {
        Zap.Login login = web.hasNonNull("login") ? Db.JSON.convertValue(web.get("login"), Zap.Login.class) : null;
        List<String> screens = new ArrayList<>();
        web.path("screens").forEach(s -> screens.add(s.asText()));
        List<Screens.Exclusion> excludes = new ArrayList<>();
        web.path("excludes").forEach(e -> excludes.add(new Screens.Exclusion(e.path("pattern").asText(),
                e.path("reason").asText(), approvedBy)));
        return new Zap.Config(web.path("baseUrl").asText(), token, login, web.path("startPath").asText("/"), screens,
                excludes, web.path("maxMinutes").asInt(5), web.path("activeScan").asBoolean());
    }

    /** 始めの画面が、ログインの画面へ移すかどうか。 */
    private static boolean sentToLogin(JsonNode web) {
        try {
            var url = java.net.URI.create(web.path("baseUrl").asText()).resolve(web.path("startPath").asText("/"));
            var response = java.net.http.HttpClient.newHttpClient().send(java.net.http.HttpRequest.newBuilder(url)
                    .timeout(java.time.Duration.ofSeconds(10)).build(),
                    java.net.http.HttpResponse.BodyHandlers.discarding());
            return response.statusCode() / 100 == 3 && response.headers().firstValue("location")
                    .map(l -> l.matches("(?i).*(log-?in|sign-?in|/auth).*")).orElse(false);
        } catch (IOException | IllegalArgumentException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
