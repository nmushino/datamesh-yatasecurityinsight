package io.quarkusdroneshop.yata.infrastructure.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import io.quarkus.runtime.Quarkus;
import io.quarkus.runtime.QuarkusApplication;
import io.quarkus.runtime.annotations.QuarkusMain;
import io.quarkusdroneshop.yata.domain.verdict.Kind;
import io.quarkusdroneshop.yata.domain.verdict.Verdict;
import io.quarkusdroneshop.yata.infrastructure.engine.Cosign;
import io.quarkusdroneshop.yata.infrastructure.engine.Rhacs;
import io.quarkusdroneshop.yata.infrastructure.engine.Trivy;
import io.quarkusdroneshop.yata.infrastructure.engine.Zap;
import io.quarkusdroneshop.yata.infrastructure.run.Evaluator;
import io.quarkusdroneshop.yata.infrastructure.run.JobRunner;
import io.quarkusdroneshop.yata.infrastructure.store.Store;
import io.quarkusdroneshop.yata.model.EngineResult;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/**
 * 段階2のコマンド。終了コードは 0 合格、1 不合格、2 判定できない、64 使い方の誤り、70 実行の失敗。
 * 手元モードでは、参考 (問題なし) が 0、参考 (問題あり) が 1、参考 (判定できない) が 2。
 */
@QuarkusMain
public class Main implements QuarkusApplication {

    private static final String USAGE = """
            使い方:
              serve                                     画面と定期実行を起動する
              scan-image --target 名前 (--image イメージ | --input tarファイル) --out 結果.json
              scan-web --target 名前 --config 設定.json --out 結果.json
              verify-signature --target 名前 --image 名前@sha256:... --key cosign.pub --out 結果.json
              import-rhacs --target 名前 --scan roxctl.json [--digest sha256:...] [--feed-date 日時] --out 結果.json
              evaluate --target 名前 --kind web,image,kafka --result 結果.json [--result ...] --report フォルダー
            """;
    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    private final Evaluator evaluator;
    private final JobRunner jobs;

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

    Main(Evaluator evaluator, JobRunner jobs) {
        this.evaluator = evaluator;
        this.jobs = jobs;
    }

    public static void main(String[] args) {
        if (args.length > 0 && args[0].equals("serve")) {
            // ログインなしでは動かさない
            for (String name : new String[] {"YATA_OIDC_ISSUER", "YATA_OIDC_CLIENT_SECRET"}) {
                if (System.getenv(name) == null || System.getenv(name).isBlank()) {
                    System.err.println(name + " がありません。Yata の画面はログインなしでは動かしません");
                    System.exit(64);
                }
            }
            System.setProperty("quarkus.oidc.tenant-enabled", "true");
        } else {
            // コマンドの実行では、待ち受けをしない
            System.setProperty("quarkus.http.host-enabled", "false");
        }
        Quarkus.run(Main.class, args);
    }

    @Override
    public int run(String... args) {
        try {
            if (!mode.equals("local") && !mode.equals("official")) {
                throw new IllegalArgumentException("YATA_MODE は local か official です");
            }
            if (args.length == 0) {
                throw new IllegalArgumentException("コマンドがありません");
            }
            if (args[0].equals("serve")) {
                jobs.start();
                System.out.println("Yata の画面を起動しました (" + mode + " モード)");
                Quarkus.waitForExit();
                return 0;
            }
            Map<String, List<String>> options = options(args);
            return switch (args[0]) {
                case "scan-image" -> {
                    String image = optional(options, "image");
                    String input = optional(options, "input");
                    if ((image == null) == (input == null)) {
                        throw new IllegalArgumentException("--image か --input のどちらか1つを指定します");
                    }
                    yield write(options, Trivy.scan(trivy, offline, one(options, "target"), image,
                            input == null ? null : Path.of(input), mode));
                }
                case "scan-web" -> write(options, new Zap(runner, zapImage, network.orElse(null), mode, System::getenv)
                        .scan(one(options, "target"), Path.of(one(options, "config"))));
                case "verify-signature" -> write(options, Cosign.verify(cosign, one(options, "target"),
                        one(options, "image"), Path.of(one(options, "key")),
                        transparencyLog, mode));
                case "import-rhacs" -> {
                    Path scan = Path.of(one(options, "scan"));
                    // 実行日時は、取り込んだ日ではなく、ファイルができた日時
                    String at = Files.getLastModifiedTime(scan).toInstant().truncatedTo(ChronoUnit.SECONDS)
                            .toString();
                    yield write(options, Rhacs.parse(JSON.readTree(scan.toFile()), one(options, "target"),
                            optional(options, "digest"), mode, at, optional(options, "feed-date")));
                }
                case "evaluate" -> evaluate(options);
                default -> throw new IllegalArgumentException("知らないコマンドです: " + args[0]);
            };
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            System.err.print(USAGE);
            return 64;
        } catch (IOException | SQLException | RuntimeException e) {
            System.err.println("失敗しました: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            return 70;
        }
    }

    private int evaluate(Map<String, List<String>> options) throws IOException, SQLException {
        String target = one(options, "target");
        Set<Kind> kinds = EnumSet.noneOf(Kind.class);
        for (String kind : one(options, "kind").split(",")) {
            kinds.add(Kind.valueOf(kind.trim().toUpperCase()));
        }
        List<EngineResult> read = new ArrayList<>();
        for (String file : options.getOrDefault("result", List.of())) {
            read.add(JSON.readValue(Path.of(file).toFile(), EngineResult.class));
        }
        Path folder = Path.of(one(options, "report"));
        Evaluator.Evaluation evaluation = evaluator.evaluate(target, kinds, read);
        Store.Saved saved = evaluation.saved();
        Verdict verdict = saved.verdict();
        Files.createDirectories(folder);
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("target", target);
        report.put("evaluatedAt", evaluation.evaluatedAt());
        report.put("verdict", verdict);
        report.put("findings", saved.diff());
        JSON.writeValue(folder.resolve("report.json").toFile(), report);
        Files.writeString(folder.resolve("report.html"), evaluation.html());
        System.out.println(verdict.outcome().label());
        verdict.reasons().forEach(r -> System.out.println("- " + r));
        return switch (verdict.outcome()) {
            case PASS, REFERENCE_OK -> 0;
            case FAIL, REFERENCE_PROBLEM -> 1;
            case UNDETERMINED, REFERENCE_UNDETERMINED -> 2;
        };
    }

    private static int write(Map<String, List<String>> options, EngineResult result) throws IOException {
        JSON.writeValue(Path.of(one(options, "out")).toFile(), result);
        result.checks().forEach(c -> System.out.println(c.id() + " " + c.status()
                + (c.reason() == null ? "" : " " + c.reason())));
        return 0;
    }

    private static Map<String, List<String>> options(String[] args) {
        Map<String, List<String>> options = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i += 2) {
            if (!args[i].startsWith("--") || i + 1 >= args.length) {
                throw new IllegalArgumentException("引数の形が違います: " + args[i]);
            }
            options.computeIfAbsent(args[i].substring(2), k -> new ArrayList<>()).add(args[i + 1]);
        }
        return options;
    }

    private static String optional(Map<String, List<String>> options, String name) {
        List<String> values = options.getOrDefault(name, List.of());
        if (values.size() > 1) {
            throw new IllegalArgumentException("--" + name + " は1つだけ指定します");
        }
        return values.isEmpty() ? null : values.get(0);
    }

    private static String one(Map<String, List<String>> options, String name) {
        String value = optional(options, name);
        if (value == null) {
            throw new IllegalArgumentException("--" + name + " がありません");
        }
        return value;
    }
}
