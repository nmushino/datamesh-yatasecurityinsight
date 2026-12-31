package io.quarkusdroneshop.yata.domain.finding;

/** 修正の連絡があった指摘が、本当に直ったか。連絡だけでは「直った」にしない。 */
public enum FixState {
    REPORTED("修正の連絡あり (未確認)"),
    CONFIRMED("修正を確認"),
    STILL_PRESENT("直っていない"),
    UNKNOWN("確認できない");

    private final String label;

    FixState(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    /**
     * @param resolved    指摘が「解消」になっている
     * @param seenRun     指摘が最後に出た (または解消した) 診断
     * @param recordedRun 連絡を記録した時点で最新だった診断
     * @param latestRun   今の最新の診断
     */
    public static FixState of(boolean resolved, long seenRun, long recordedRun, long latestRun) {
        if (resolved) {
            return CONFIRMED;
        }
        if (latestRun <= recordedRun) {
            return REPORTED;
        }
        return seenRun > recordedRun ? STILL_PRESENT : UNKNOWN;
    }
}
