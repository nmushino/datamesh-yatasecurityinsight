package io.quarkusdroneshop.yata.domain.verdict;

import io.quarkusdroneshop.yata.model.EngineResult;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * コンポーネントの検査だけの回に、前の回から持ち越す結果。今の設定にある種類の分だけを持ち越す。
 * 取り込んだ結果は、持ち越さずに毎回読み直す。日付は元のままなので、7日を過ぎると「判定できない」になる。
 */
public final class Carry {

    /** エンジンと、それを動かす設定の項目。 */
    private static final Map<String, String> ENGINES = Map.of("zap", "web", "api-probe", "api", "load-guard", "api",
            "mcp-probe", "mcp", "postgres-probe", "postgres", "iceberg-probe", "iceberg", "kafka-probe", "kafka",
            "kafka-matrix", "kafkaExpect");

    private Carry() {}

    public static List<EngineResult> of(List<EngineResult> previous, Set<String> configured) {
        return previous.stream()
                .filter(r -> ENGINES.containsKey(r.engine()) && configured.contains(ENGINES.get(r.engine())))
                .toList();
    }
}
