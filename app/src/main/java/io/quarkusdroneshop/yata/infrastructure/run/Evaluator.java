package io.quarkusdroneshop.yata.infrastructure.run;

import io.quarkusdroneshop.yata.domain.finding.Diff;
import io.quarkusdroneshop.yata.domain.report.Report;
import io.quarkusdroneshop.yata.domain.verdict.Inputs;
import io.quarkusdroneshop.yata.domain.verdict.Judge;
import io.quarkusdroneshop.yata.domain.verdict.Kind;
import io.quarkusdroneshop.yata.infrastructure.store.Store;
import io.quarkusdroneshop.yata.model.EngineResult;
import jakarta.enterprise.context.ApplicationScoped;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/** 結果を判定して保存し、レポートを作る。コマンドと画面の実行で同じものを使う。 */
@ApplicationScoped
public class Evaluator {

    public record Evaluation(long run, String evaluatedAt, Store.Saved saved, String html) {}

    private final Store store;

    @ConfigProperty(name = "yata.mode")
    String mode;

    Evaluator(Store store) {
        this.store = store;
    }

    public Evaluation evaluate(String target, Set<Kind> kinds, List<EngineResult> read) throws SQLException {
        List<EngineResult> results = Inputs.validated(read);
        OffsetDateTime now = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS);
        boolean local = mode.equals("local");
        Set<String> excluded = store.excluded(target);
        int minCoverage = store.minCoverage();
        Store.Recorded recorded = store.record(target, mode, now, results, open -> {
            Diff diff = Diff.of(open, results);
            return new Store.Saved(diff, Judge.judge(kinds, local, results, diff.unconfirmed(), now, excluded, minCoverage));
        });
        Store.Saved saved = recorded.saved();
        String html = Report.html("R-" + recorded.run(), target, now.toString(), saved.verdict(), saved.diff(), results);
        store.report(recorded.run(), saved.diff(), html);
        return new Evaluation(recorded.run(), now.toString(), saved, html);
    }
}
