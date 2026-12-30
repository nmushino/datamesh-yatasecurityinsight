package io.quarkusdroneshop.yata.model;

import java.util.List;

/**
 * すべての検査エンジンが返す共通の形式 (docs/design.md の4章)。
 *
 * @param scope    調べた場所。前回の指摘を「解消」にできるのは、前回の場所をすべて含む場合だけ
 * @param subjects 調べたものを特定する値 (イメージの sha256 など)。ない場合は空
 * @param coverage 画面の診断の場合だけ。ほかは null
 * @param reach    役割ごとの到達の一覧。調べないエンジンは空
 */
public record EngineResult(String engine, String engineVersion, String feedDate, String mode, String startedAt,
                           List<CheckResult> checks, List<Finding> findings, List<String> scope,
                           List<String> subjects, Coverage coverage, List<Reach> reach) {

    public EngineResult {
        reach = reach == null ? List.of() : reach;
    }

    public EngineResult(String engine, String engineVersion, String feedDate, String mode, String startedAt,
                        List<CheckResult> checks, List<Finding> findings, List<String> scope, List<String> subjects,
                        Coverage coverage) {
        this(engine, engineVersion, feedDate, mode, startedAt, checks, findings, scope, subjects, coverage, List.of());
    }

    public EngineResult(String engine, String engineVersion, String feedDate, String mode, String startedAt,
                        List<CheckResult> checks, List<Finding> findings, List<String> scope, List<String> subjects) {
        this(engine, engineVersion, feedDate, mode, startedAt, checks, findings, scope, subjects, null);
    }
}
