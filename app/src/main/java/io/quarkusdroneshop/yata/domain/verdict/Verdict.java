package io.quarkusdroneshop.yata.domain.verdict;

import io.quarkusdroneshop.yata.model.CheckResult;
import java.util.List;
import java.util.Map;

public record Verdict(Outcome outcome, List<String> reasons, List<CheckResult> checks, List<String> notApplicable,
                      Map<String, Integer> severityCounts, String policyVersion) {

    public enum Outcome {
        PASS("合格"), FAIL("不合格"), UNDETERMINED("判定できない"),
        REFERENCE_OK("参考 (問題なし)"), REFERENCE_PROBLEM("参考 (問題あり)"),
        REFERENCE_UNDETERMINED("参考 (判定できない)");

        private final String label;

        Outcome(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }
}
