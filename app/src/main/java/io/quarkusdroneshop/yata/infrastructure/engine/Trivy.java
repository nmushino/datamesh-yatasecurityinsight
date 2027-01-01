package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;

/**
 * Trivy を実行して共通形式にする。何を調べたかは出力から分からないので、実行もここで行う。
 * ライセンスは調べない。秘密情報の値と、前後の行は取り込まない。
 */
public final class Trivy {

    private static final String ENGINE = "trivy";
    private static final ObjectMapper JSON = new ObjectMapper();

    private Trivy() {}

    /** @param image レジストリのイメージ名。tar を調べる場合は null */
    public static EngineResult scan(String trivy, boolean offline, String target, String image, Path tar,
                                    String mode) {
        return scan(trivy, offline, target, image, tar, mode, null, (format, sbom) -> {});
    }

    /**
     * @param vex  脆弱性の影響の申告 (VEX)。該当する指摘は外す
     * @param sbom 調べたイメージの SBOM の受け取り先
     */
    public static EngineResult scan(String trivy, boolean offline, String target, String image, Path tar,
                                    String mode, Path vex, BiConsumer<String, String> sbom) {
        String startedAt = now();
        try {
            var version = JSON.readTree(Commands.run(List.of(trivy, "version", "--format", "json")).stdout());
            List<String> command = new ArrayList<>(List.of(trivy, "image", "--quiet", "--format", "json",
                    "--scanners", "vuln,secret", "--list-all-pkgs"));
            if (vex != null) {
                command.addAll(List.of("--vex", vex.toString(), "--show-suppressed"));
            }
            if (offline) {
                command.addAll(List.of("--skip-db-update", "--skip-java-db-update", "--offline-scan"));
            }
            if (tar != null) {
                command.addAll(List.of("--input", tar.toString()));
            } else {
                command.addAll(List.of("--", image));
            }
            var output = Commands.run(command);
            if (output.exitCode() != 0) {
                return failed(target, mode, startedAt, "trivy が失敗しました (終了コード " + output.exitCode() + ")");
            }
            // 実行の後でもう一度読む。実行中に脆弱性情報が更新される場合がある
            var after = JSON.readTree(Commands.run(List.of(trivy, "version", "--format", "json")).stdout());
            EngineResult result = parse(JSON.readTree(output.stdout()), target, mode, startedAt,
                    version.path("Version").asText(), after.path("VulnerabilityDB").path("UpdatedAt").asText(null));
            export(trivy, output.stdout(), sbom);
            return result;
        } catch (IOException e) {
            return failed(target, mode, startedAt, "trivy を実行できません: " + e.getClass().getSimpleName());
        }
    }

    /** 同じ結果から SBOM を作る。作れなくても、診断の結果は変えない。 */
    private static void export(String trivy, String report, BiConsumer<String, String> sbom) throws IOException {
        Path file = Files.createTempFile("yata-report", ".json");
        try {
            Files.writeString(file, report);
            for (String format : List.of("cyclonedx", "spdx-json")) {
                var converted = Commands.run(List.of(trivy, "convert", "--quiet", "--format", format, file.toString()));
                if (converted.exitCode() == 0) {
                    sbom.accept(format, converted.stdout());
                }
            }
        } finally {
            Files.deleteIfExists(file);
        }
    }

    /**
     * 依存関係のファイル (ロックファイルや SBOM) を調べる。ファイルの中の参照先へは通信しない。
     *
     * @param files 名前と内容。SBOM は名前で見分ける
     */
    public static EngineResult files(String trivy, boolean offline, String target, Map<String, String> files, Path vex,
                                     String mode) {
        String startedAt = now();
        List<Finding> findings = new ArrayList<>();
        List<String> empty = new ArrayList<>();
        int excluded = 0;
        Path work = null;
        try {
            var version = JSON.readTree(Commands.run(List.of(trivy, "version", "--format", "json")).stdout());
            work = Files.createTempDirectory("yata-deps");
            for (var file : files.entrySet()) {
                Path directory = Files.createDirectory(work.resolve(Integer.toString(files.size() + findings.size())
                        + "-" + Math.abs(file.getKey().hashCode())));
                Path path = Files.writeString(directory.resolve(file.getKey()), file.getValue());
                boolean isSbom = isSbom(file.getKey());
                List<String> command = new ArrayList<>(List.of(trivy, isSbom ? "sbom" : "fs", "--quiet", "--format",
                        "json", "--scanners", "vuln", "--offline-scan", "--list-all-pkgs"));
                if (offline) {
                    command.addAll(List.of("--skip-db-update", "--skip-java-db-update"));
                }
                if (vex != null) {
                    command.addAll(List.of("--vex", vex.toString(), "--show-suppressed"));
                }
                command.add((isSbom ? path : directory).toString());
                var output = Commands.run(command);
                if (output.exitCode() != 0) {
                    return dependencyFailed(target, mode, startedAt, file.getKey() + " を trivy で調べられません");
                }
                JsonNode results = JSON.readTree(output.stdout()).path("Results");
                int packages = 0;
                for (JsonNode result : results) {
                    packages += result.path("Packages").size();
                    var dependencies = new Dependencies(result);
                    excluded += result.path("ExperimentalModifiedFindings").size();
                    for (JsonNode v : result.path("Vulnerabilities")) {
                        String component = v.path("PkgName").asText();
                        Map<String, Object> evidence = new LinkedHashMap<>();
                        evidence.put("component", component);
                        evidence.put("cve", v.path("VulnerabilityID").asText());
                        evidence.put("installed", v.path("InstalledVersion").asText());
                        evidence.put("fixed", v.path("FixedVersion").asText(""));
                        dependencies.describe(v, evidence);
                        add(findings, "DEPENDENCY-VULN", severity(v.path("Severity").asText()),
                                "file://" + file.getKey() + "#" + component, "依存するコンポーネントに公表済みの脆弱性がある",
                                evidence);
                    }
                }
                // コンポーネントを1つも読めなかったファイルは、調べたことにしない
                if (packages == 0) {
                    empty.add(file.getKey());
                }
            }
            CheckResult check = !empty.isEmpty()
                    ? new CheckResult("DEPENDENCY-VULN", Status.ERROR, "コンポーネントを読めないファイル: " + String.join(", ", empty))
                    : withExcluded(check("DEPENDENCY-VULN", findings), excluded);
            return new EngineResult("deps", version.path("Version").asText(),
                    version.path("VulnerabilityDB").path("UpdatedAt").asText(null), mode, startedAt, List.of(check),
                    findings, List.of("deps:" + target), List.of());
        } catch (IOException e) {
            return dependencyFailed(target, mode, startedAt, "trivy を実行できません: " + e.getClass().getSimpleName());
        } finally {
            delete(work);
        }
    }

    /**
     * Git リポジトリの依存するコンポーネントと秘密情報を調べる。コードの欠陥は調べない。
     *
     * @param token 非公開のリポジトリを読むトークン。なければ null
     */
    public static EngineResult repository(String trivy, boolean offline, String target, String url, String token,
                                          String mode) {
        String startedAt = now();
        try {
            var version = JSON.readTree(Commands.run(List.of(trivy, "version", "--format", "json")).stdout());
            List<String> command = new ArrayList<>(List.of(trivy, "repo", "--quiet", "--format", "json", "--scanners",
                    "vuln,secret", "--offline-scan", "--list-all-pkgs"));
            if (offline) {
                command.addAll(List.of("--skip-db-update", "--skip-java-db-update"));
            }
            command.add(url);
            var output = Commands.run(command, token == null ? Map.of()
                    : Map.of("GITHUB_TOKEN", token, "GITLAB_TOKEN", token), line -> {});
            if (output.exitCode() != 0) {
                return repositoryFailed(target, mode, startedAt, "リポジトリを取得できないか、調べられません");
            }
            return repository(JSON.readTree(output.stdout()), target, mode, startedAt, version.path("Version").asText(),
                    version.path("VulnerabilityDB").path("UpdatedAt").asText(null));
        } catch (IOException e) {
            return repositoryFailed(target, mode, startedAt, "trivy を実行できません: " + e.getClass().getSimpleName());
        }
    }

    static EngineResult repository(JsonNode report, String target, String mode, String startedAt, String version,
                                   String feedDate) {
        List<Finding> findings = new ArrayList<>();
        for (JsonNode result : report.path("Results")) {
            String file = result.path("Target").asText();
            var dependencies = new Dependencies(result);
            for (JsonNode v : result.path("Vulnerabilities")) {
                String component = v.path("PkgName").asText();
                Map<String, Object> evidence = new LinkedHashMap<>();
                evidence.put("component", component);
                evidence.put("cve", v.path("VulnerabilityID").asText());
                evidence.put("installed", v.path("InstalledVersion").asText());
                evidence.put("fixed", v.path("FixedVersion").asText(""));
                dependencies.describe(v, evidence);
                add(findings, "REPO-VULN", severity(v.path("Severity").asText()), "repo://" + file + "#" + component,
                        "依存するコンポーネントに公表済みの脆弱性がある", evidence);
            }
            for (JsonNode s : result.path("Secrets")) {
                // Match と Code には値が入るので、読まない
                add(findings, "REPO-SECRET", severity(s.path("Severity").asText()), "repo://" + file,
                        "リポジトリに秘密情報が入っている",
                        Map.of("component", s.path("RuleID").asText(), "line", s.path("StartLine").asInt()));
            }
        }
        // コンポーネントの一覧がないリポジトリは、コンポーネントを調べたことにしない
        boolean packages = false;
        for (JsonNode result : report.path("Results")) {
            packages |= result.path("Class").asText().equals("lang-pkgs");
        }
        CheckResult vuln = packages ? check("REPO-VULN", findings.stream().filter(f -> f.checkId().equals("REPO-VULN")).toList())
                : new CheckResult("REPO-VULN", Status.ERROR, "依存関係のファイル (ロックファイルなど) がありません");
        return new EngineResult("repo", version, feedDate, mode, startedAt,
                List.of(vuln, check("REPO-SECRET", findings.stream().filter(f -> f.checkId().equals("REPO-SECRET")).toList())),
                findings, List.of("repo:" + target), List.of());
    }

    private static EngineResult repositoryFailed(String target, String mode, String startedAt, String reason) {
        return new EngineResult("repo", "unknown", null, mode, startedAt,
                List.of(new CheckResult("REPO-VULN", Status.ERROR, reason),
                        new CheckResult("REPO-SECRET", Status.ERROR, reason)),
                List.of(), List.of("repo:" + target), List.of());
    }

    public static boolean isSbom(String name) {
        return name.endsWith(".cdx.json") || name.endsWith(".spdx.json");
    }

    private static EngineResult dependencyFailed(String target, String mode, String startedAt, String reason) {
        return new EngineResult("deps", "unknown", null, mode, startedAt,
                List.of(new CheckResult("DEPENDENCY-VULN", Status.ERROR, reason)), List.of(),
                List.of("deps:" + target), List.of());
    }

    private static CheckResult withExcluded(CheckResult check, int excluded) {
        return excluded == 0 ? check : new CheckResult(check.id(), check.status(),
                (check.reason() == null ? "" : check.reason() + "、") + "VEX により " + excluded + " 件を除外");
    }

    private static void delete(Path work) {
        if (work == null) {
            return;
        }
        try (var paths = Files.walk(work)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException e) {
            // 一時フォルダーが残っても、結果は変わらない
        }
    }

    static EngineResult parse(JsonNode report, String target, String mode, String startedAt, String version,
                              String feedDate) {
        if (!report.hasNonNull("ArtifactName") || !report.path("Results").isArray()) {
            return failed(target, mode, startedAt, "trivy の出力の形が想定と違います");
        }
        List<Finding> findings = new ArrayList<>();
        for (JsonNode result : report.get("Results")) {
            var dependencies = new Dependencies(result);
            for (JsonNode v : result.path("Vulnerabilities")) {
                String component = v.path("PkgName").asText();
                Map<String, Object> evidence = new LinkedHashMap<>();
                evidence.put("component", component);
                evidence.put("cve", v.path("VulnerabilityID").asText());
                evidence.put("installed", v.path("InstalledVersion").asText());
                evidence.put("fixed", v.path("FixedVersion").asText(""));
                dependencies.describe(v, evidence);
                add(findings, "CONTAINER-VULN", severity(v.path("Severity").asText()), "pkg://" + component,
                        "コンポーネントに公表済みの脆弱性がある", evidence);
            }
            for (JsonNode s : result.path("Secrets")) {
                // Match と Code には値が入るので、読まない
                add(findings, "CONTAINER-SECRET", severity(s.path("Severity").asText()),
                        "file://" + result.path("Target").asText(), "秘密情報が入っている",
                        Map.of("component", s.path("RuleID").asText(), "line", s.path("StartLine").asInt()));
            }
        }
        JsonNode os = report.path("Metadata").path("OS");
        CheckResult eol;
        if (!os.hasNonNull("Family")) {
            eol = new CheckResult("CONTAINER-EOL", Status.NOT_RUN, "OS を特定できません");
        } else if (os.path("EOSL").asBoolean()) {
            String name = os.path("Family").asText() + " " + os.path("Name").asText();
            add(findings, "CONTAINER-EOL", "HIGH", "os://" + os.path("Family").asText(), "サポートが切れた OS",
                    Map.of("component", name));
            eol = new CheckResult("CONTAINER-EOL", Status.FAILED, "サポートが切れた OS");
        } else {
            eol = new CheckResult("CONTAINER-EOL", Status.PASSED, null);
        }
        int excluded = 0;
        for (JsonNode result : report.get("Results")) {
            excluded += result.path("ExperimentalModifiedFindings").size();
        }
        List<CheckResult> checks = List.of(withExcluded(check("CONTAINER-VULN", findings), excluded), eol,
                check("CONTAINER-SECRET", findings));
        List<String> subjects = new ArrayList<>();
        for (JsonNode digest : report.path("Metadata").path("RepoDigests")) {
            subjects.add(digest.asText().substring(digest.asText().indexOf('@') + 1));
        }
        return new EngineResult(ENGINE, version, feedDate, mode, startedAt, checks, findings,
                List.of("image:" + target), subjects);
    }

    private static CheckResult check(String id, List<Finding> findings) {
        long count = findings.stream().filter(f -> f.checkId().equals(id)).count();
        return count == 0 ? new CheckResult(id, Status.PASSED, null)
                : new CheckResult(id, Status.FAILED, count + " 件");
    }

    private static void add(List<Finding> findings, String checkId, String severity, String location, String summary,
                            Map<String, Object> evidence) {
        Finding finding = Finding.of(ENGINE, checkId, severity, location, summary, evidence);
        if (findings.stream().noneMatch(f -> f.fingerprint().equals(finding.fingerprint()))) {
            findings.add(finding);
        }
    }

    private static String severity(String value) {
        return switch (value) {
            case "CRITICAL", "HIGH" -> "HIGH";
            case "MEDIUM" -> "MEDIUM";
            default -> "LOW";
        };
    }

    private static EngineResult failed(String target, String mode, String startedAt, String reason) {
        List<CheckResult> checks = List.of("CONTAINER-VULN", "CONTAINER-EOL", "CONTAINER-SECRET").stream()
                .map(id -> new CheckResult(id, Status.ERROR, reason)).toList();
        return new EngineResult(ENGINE, "unknown", null, mode, startedAt, checks, List.of(),
                List.of("image:" + target), List.of());
    }

    static String now() {
        return OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
    }
}
