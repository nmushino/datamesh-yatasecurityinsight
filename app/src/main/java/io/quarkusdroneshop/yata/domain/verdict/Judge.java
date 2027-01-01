package io.quarkusdroneshop.yata.domain.verdict;

import io.quarkusdroneshop.yata.domain.finding.OpenFinding;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.Coverage;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** 合否の判定 (docs/design.md の5章)。通信も DB も使わない。同じ入力なら同じ結果になる。 */
public final class Judge {

    public static final String POLICY_VERSION = "2026-12-31.8";

    public static final int MIN_COVERAGE_PERCENT = 90;
    /** 脆弱性情報とルールの日付を確かめるエンジンと、許す古さ。 */
    private static final Map<String, Duration> MAX_FEED_AGE = Map.of("trivy", Duration.ofDays(3),
            "rhacs", Duration.ofDays(3), "repo", Duration.ofDays(3), "zap", Duration.ofDays(14));
    private static final Duration MAX_RESULT_AGE = Duration.ofDays(7);
    private static final String SIGNATURE = "IMAGE-SIGNATURE";

    private Judge() {}

    /**
     * @param local       本体が手元モードか。手元モードの結果が1つでもあれば「参考」になる
     * @param unconfirmed 前回までの指摘のうち、直ったか確かめられていないもの
     */
    public static Verdict judge(Set<Kind> kinds, boolean local, List<EngineResult> results,
                                List<OpenFinding> unconfirmed, OffsetDateTime now) {
        return judge(kinds, local, results, unconfirmed, now, Set.of());
    }

    /** @param excluded 承認された除外の指摘 ({@link #key})。件数に入れない */
    public static Verdict judge(Set<Kind> kinds, boolean local, List<EngineResult> results,
                                List<OpenFinding> unconfirmed, OffsetDateTime now, Set<String> excluded) {
        return judge(kinds, local, results, unconfirmed, now, excluded, MIN_COVERAGE_PERCENT);
    }

    /** @param minCoverage 調べた画面の割合の下限。変えられる条件はこれだけ */
    public static Verdict judge(Set<Kind> kinds, boolean local, List<EngineResult> results,
                                List<OpenFinding> unconfirmed, OffsetDateTime now, Set<String> excluded,
                                int minCoverage) {
        Set<String> required = new LinkedHashSet<>();
        List<String> notApplicable = new ArrayList<>();
        for (Kind kind : Kind.values()) {
            if (kinds.contains(kind)) {
                required.addAll(kind.requiredChecks());
            } else {
                notApplicable.add(switch (kind) {
                    case WEB -> "画面の診断と、調べた画面の割合の条件";
                    case API -> "API の試験 (呼ぶ API を保存していません)";
                    case MCP -> "MCP サーバの試験";
                    case POSTGRES -> "Postgres の試験";
                    case ICEBERG -> "Iceberg の試験";
                    case IMAGE -> "イメージの検査と署名の条件";
                    case KAFKA -> "Kafka の試験";
                    case REPO -> "Git リポジトリの解析";
                    case OS -> "OS の設定の基準の確認 (OpenSCAP の結果を取り込んでいません)";
                });
            }
        }

        List<CheckResult> checks = merge(required, results);
        Map<String, Integer> counts = new LinkedHashMap<>(Map.of());
        for (String severity : List.of("HIGH", "MEDIUM", "LOW")) {
            counts.put(severity, 0);
        }
        // 道具をまたいだ同じコンポーネントの同じ CVE は、1件に数える。重要度は高い方
        int duplicates = 0;
        Map<String, Map<String, List<String>>> same = new LinkedHashMap<>();
        for (EngineResult r : results) {
            for (Finding f : r.findings()) {
                if (excluded.contains(key(r.engine(), f))) {
                    continue;
                }
                Object cve = f.evidence().get("cve");
                Object component = f.evidence().get("component");
                if (cve == null || component == null) {
                    counts.merge(f.severity(), 1, Integer::sum);
                } else {
                    same.computeIfAbsent(cve + "\n" + component, k -> new LinkedHashMap<>())
                            .computeIfAbsent(r.engine(), k -> new ArrayList<>()).add(f.severity());
                }
            }
        }
        for (Map<String, List<String>> engines : same.values()) {
            int size = engines.values().stream().mapToInt(List::size).max().orElse(0);
            duplicates += engines.values().stream().mapToInt(List::size).sum() - size;
            engines.values().stream().flatMap(List::stream).sorted((a, b) -> rankOf(a) - rankOf(b)).limit(size)
                    .forEach(s -> counts.merge(s, 1, Integer::sum));
        }

        List<String> fail = new ArrayList<>();
        if (counts.get("HIGH") > 0) {
            fail.add("「高」の指摘が " + counts.get("HIGH") + " 件あります");
        }
        for (CheckResult c : checks) {
            if (c.id().equals(SIGNATURE) && required.contains(SIGNATURE) && c.status() != Status.PASSED) {
                fail.add("署名がないか、確かめられません");
            }
        }

        List<String> undetermined = new ArrayList<>();
        if (kinds.contains(Kind.WEB)) {
            Coverage coverage = results.stream().map(EngineResult::coverage).filter(Objects::nonNull).findFirst()
                    .orElse(null);
            if (coverage == null || coverage.total() == 0) {
                undetermined.add("調べた画面の割合が分かりません");
            } else if (coverage.examined() * 100 < coverage.total() * minCoverage) {
                fail.add("調べた画面が " + minCoverage + "% 未満です (" + coverage.examined() + " / "
                        + coverage.total() + ")");
            }
        }
        for (CheckResult c : checks) {
            // API の試験は、設定した追加の確認が実行できなかった場合も判定しない
            if ((required.contains(c.id()) || c.id().startsWith("API-")) && (c.status() == Status.ERROR || c.status() == Status.NOT_RUN)) {
                undetermined.add(c.id() + " が" + (c.status() == Status.ERROR ? "失敗しました" : "未実施です"));
            }
        }
        for (EngineResult r : results) {
            Duration limit = MAX_FEED_AGE.get(r.engine());
            if (limit != null) {
                if (r.feedDate() == null) {
                    undetermined.add(r.engine() + " の脆弱性情報やルールの日付が分かりません");
                } else if (age(r.feedDate(), now).compareTo(limit) >= 0) {
                    undetermined.add(r.engine() + " の脆弱性情報やルールが" + limit.toDays() + "日以上古いです");
                }
            }
            if (age(r.startedAt(), now).compareTo(MAX_RESULT_AGE) >= 0) {
                undetermined.add(r.engine() + " の結果が7日以上前のものです");
            }
        }
        long stillOpen = unconfirmed.stream().filter(o -> !excluded.contains(key(o.engine(), o.finding())))
                .map(OpenFinding::finding).map(Finding::severity)
                .filter("HIGH"::equals).count();
        if (stillOpen > 0) {
            undetermined.add("前回までの「高」の指摘 " + stillOpen + " 件が、直ったか確認できていません");
        }

        Verdict.Outcome outcome = !fail.isEmpty() ? Verdict.Outcome.FAIL
                : !undetermined.isEmpty() ? Verdict.Outcome.UNDETERMINED : Verdict.Outcome.PASS;
        List<String> reasons = new ArrayList<>(fail);
        reasons.addAll(undetermined);
        long skipped = results.stream()
                .flatMap(r -> r.findings().stream().filter(f -> excluded.contains(key(r.engine(), f)))).count();
        if (skipped > 0) {
            reasons.add("承認された除外 " + skipped + " 件は、件数に入れていません");
        }
        if (duplicates > 0) {
            reasons.add("別の道具が同じ脆弱性を指摘した " + duplicates + " 件は、まとめて数えています");
        }
        if (local || results.stream().anyMatch(r -> !"official".equals(r.mode()))) {
            outcome = switch (outcome) {
                case PASS -> Verdict.Outcome.REFERENCE_OK;
                case UNDETERMINED -> Verdict.Outcome.REFERENCE_UNDETERMINED;
                default -> Verdict.Outcome.REFERENCE_PROBLEM;
            };
            reasons.add("手元モードの結果を含むため、参考扱いです");
        }
        return new Verdict(outcome, reasons, checks, notApplicable, Collections.unmodifiableMap(counts),
                minCoverage == MIN_COVERAGE_PERCENT ? POLICY_VERSION
                        : POLICY_VERSION + " (画面 " + minCoverage + "%)");
    }

    private static int rankOf(String severity) {
        return List.of("HIGH", "MEDIUM", "LOW").indexOf(severity);
    }

    public static String key(String engine, Finding finding) {
        return engine + "/" + finding.fingerprint();
    }

    private static Duration age(String time, OffsetDateTime now) {
        return Duration.between(OffsetDateTime.parse(time), now);
    }

    /**
     * エンジンをまたいで確認ごとにまとめる。FAILED、ERROR、PASSED、NOT_RUN の順に優先する。
     * あるエンジンが調べられない確認を、別のエンジンが調べた場合は、その結果を使う。
     */
    private static List<CheckResult> merge(Set<String> required, List<EngineResult> results) {
        Set<String> ids = new LinkedHashSet<>(required);
        results.forEach(r -> r.checks().forEach(c -> ids.add(c.id())));
        List<CheckResult> merged = new ArrayList<>();
        for (String id : ids) {
            CheckResult best = new CheckResult(id, Status.NOT_RUN, "結果がありません");
            int rank = -1;
            for (EngineResult result : results) {
                for (CheckResult c : result.checks()) {
                    if (c.id().equals(id) && rank(c.status()) > rank) {
                        best = c;
                        rank = rank(c.status());
                    }
                }
            }
            merged.add(best);
        }
        return merged;
    }

    private static int rank(Status status) {
        return switch (status) {
            case FAILED -> 3;
            case ERROR -> 2;
            case PASSED -> 1;
            case NOT_RUN -> 0;
        };
    }
}
