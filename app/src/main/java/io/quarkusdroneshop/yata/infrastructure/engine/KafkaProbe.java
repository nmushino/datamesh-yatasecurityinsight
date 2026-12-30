package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.model.EngineResult;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Kafka の試験プログラムを別のプロセスで動かす。 */
public final class KafkaProbe {

    private KafkaProbe() {}

    /** トピックと ACL の一覧 (JSON)。読むだけ。 */
    public static String acls(String classpath, Path config) throws IOException {
        Path out = Files.createTempFile("yata-acls", ".json");
        try {
            var output = Commands.run(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                    "-cp", classpath, "io.quarkusdroneshop.yata.probe.Main", "--acls", config.toString(),
                    out.toString()));
            if (Files.size(out) == 0) {
                throw new IOException("ACL を読めません (終了コード " + output.exitCode() + ")");
            }
            return Files.readString(out);
        } finally {
            Files.deleteIfExists(out);
        }
    }

    public static EngineResult run(String classpath, Path config) throws IOException {
        Path out = Files.createTempFile("yata-kafka", ".json");
        try {
            var output = Commands.run(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                    "-cp", classpath, "io.quarkusdroneshop.yata.probe.Main", config.toString(), out.toString()));
            if (Files.size(out) == 0) {
                throw new IOException("Kafka の試験を実行できません (終了コード " + output.exitCode() + ")");
            }
            return new ObjectMapper().readValue(out.toFile(), EngineResult.class);
        } finally {
            Files.deleteIfExists(out);
        }
    }
}
