package io.quarkusdroneshop.yata.probe;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;

/** 使い方: Main 設定.json [結果.json]。終了コードは 0 すべて合格、1 不合格あり、2 判定できない項目あり。 */
public final class Main {

    static final String VERSION = "0.1.0";

    private Main() {}

    public static void main(String[] args) throws Exception {
        if (args.length == 3 && args[0].equals("--acls")) {
            Files.writeString(Path.of(args[2]), AclDump.json(Config.load(Path.of(args[1]), System::getenv)));
            return;
        }
        if (args.length < 1 || args.length > 2) {
            System.err.println("使い方: yata-kafka-probe 設定.json [結果.json]");
            System.exit(64);
        }
        Config config = Config.load(Path.of(args[0]), System::getenv);
        String startedAt = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        Results results = new Probe(config).run();
        List<CheckResult> checks = results.checks();
        EngineResult result = new EngineResult(Results.ENGINE, VERSION, null, config.mode(), startedAt, checks,
                results.findings(), scope(config), List.of(), null, results.reach());
        String json = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT).writeValueAsString(result);
        if (args.length == 2) {
            Files.writeString(Path.of(args[1]), json);
        } else {
            System.out.println(json);
        }
        checks.forEach(c -> System.err.printf("%-20s %-8s %s%n", c.id(), c.status(),
                c.reason() == null ? "" : c.reason()));
        System.exit(exitCode(checks));
    }

    /** 調べた接続先、トピック、認証方式、立場。 */
    private static List<String> scope(Config config) {
        List<String> scope = new ArrayList<>();
        config.listeners().forEach(l -> scope.add("listener:" + l));
        config.topics().forEach(t -> scope.add("topic:" + t));
        config.methods().forEach(m -> scope.add("method:" + m.name()));
        if (config.stances() != null) {
            config.stances().forEach(s -> scope.add("stance:" + s.name()));
        }
        return scope;
    }

    static int exitCode(List<CheckResult> checks) {
        if (checks.stream().anyMatch(c -> c.status() == Status.FAILED)) {
            return 1;
        }
        return checks.stream().anyMatch(c -> c.status() != Status.PASSED) ? 2 : 0;
    }
}
