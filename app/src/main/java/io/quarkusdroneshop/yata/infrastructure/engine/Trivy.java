package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
        String startedAt = now();
        try {
            var version = JSON.readTree(Commands.run(List.of(trivy, "version", "--format", "json")).stdout());
            List<String> command = new ArrayList<>(List.of(trivy, "image", "--quiet", "--format", "json",
                    "--scanners", "vuln,secret"));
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
            return parse(JSON.readTree(output.stdout()), target, mode, startedAt,
                    version.path("Version").asText(), after.path("VulnerabilityDB").path("UpdatedAt").asText(null));
        } catch (IOException e) {
            return failed(target, mode, startedAt, "trivy を実行できません: " + e.getClass().getSimpleName());
        }
    }

    static EngineResult parse(JsonNode report, String target, String mode, String startedAt, String version,
                              String feedDate) {
        if (!report.hasNonNull("ArtifactName") || !report.path("Results").isArray()) {
            return failed(target, mode, startedAt, "trivy の出力の形が想定と違います");
        }
        List<Finding> findings = new ArrayList<>();
        for (JsonNode result : report.get("Results")) {
            for (JsonNode v : result.path("Vulnerabilities")) {
                String component = v.path("PkgName").asText();
                Map<String, Object> evidence = new LinkedHashMap<>();
                evidence.put("component", component);
                evidence.put("cve", v.path("VulnerabilityID").asText());
                evidence.put("installed", v.path("InstalledVersion").asText());
                evidence.put("fixed", v.path("FixedVersion").asText(""));
                add(findings, "CONTAINER-VULN", severity(v.path("Severity").asText()), "pkg://" + component,
                        "部品に公表済みの脆弱性がある", evidence);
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
        List<CheckResult> checks = List.of(check("CONTAINER-VULN", findings), eol,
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
