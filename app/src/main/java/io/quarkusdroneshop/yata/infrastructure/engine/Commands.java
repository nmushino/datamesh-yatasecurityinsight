package io.quarkusdroneshop.yata.infrastructure.engine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** 外部のコマンドをシェルを通さずに実行する。 */
final class Commands {

    record Output(int exitCode, String stdout, String stderr) {}

    private Commands() {}

    static Output run(List<String> command) throws IOException {
        return run(command, Map.of());
    }

    /** environment の値は引数に出さずに渡せる。 */
    static Output run(List<String> command, Map<String, String> environment) throws IOException {
        return run(command, environment, line -> {});
    }

    /** onLine には、実行中の標準出力を行ごとに渡す (呼び出し元のスレッドで)。 */
    static Output run(List<String> command, Map<String, String> environment, Consumer<String> onLine)
            throws IOException {
        return run(command, environment, onLine, 10);
    }

    static Output run(List<String> command, Map<String, String> environment, Consumer<String> onLine, int minutes)
            throws IOException {
        Path out = Files.createTempFile("yata-out", ".txt");
        Path err = Files.createTempFile("yata-err", ".txt");
        Process process = null;
        try {
            ProcessBuilder builder = new ProcessBuilder(command).redirectOutput(out.toFile())
                    .redirectError(err.toFile());
            builder.environment().putAll(environment);
            process = builder.start();
            long deadline = System.nanoTime() + TimeUnit.MINUTES.toNanos(minutes);
            int seen = 0;
            boolean running = true;
            while (running) {
                running = !process.waitFor(1, TimeUnit.SECONDS);
                List<String> lines = new String(Files.readAllBytes(out), StandardCharsets.UTF_8).lines().toList();
                // 書いている途中の最後の行は、次に読む
                for (; seen < lines.size() - (running ? 1 : 0); seen++) {
                    onLine.accept(lines.get(seen));
                }
                if (running && System.nanoTime() > deadline) {
                    process.destroy();
                    throw new IOException("時間切れです");
                }
            }
            return new Output(process.exitValue(), Files.readString(out), Files.readString(err));
        } catch (InterruptedException e) {
            if (process != null) {
                process.destroyForcibly();
            }
            Thread.currentThread().interrupt();
            throw new IOException("中断されました", e);
        } finally {
            Files.deleteIfExists(out);
            Files.deleteIfExists(err);
        }
    }
}
