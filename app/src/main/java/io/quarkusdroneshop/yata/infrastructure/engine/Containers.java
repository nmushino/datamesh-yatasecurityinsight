package io.quarkusdroneshop.yata.infrastructure.engine;

import java.io.IOException;
import java.util.List;
import java.util.Map;

/** コンテナのコマンドを実行する。 */
public final class Containers {

    public record Result(int code, String out) {}

    private Containers() {}

    public static Result run(List<String> command, Map<String, String> environment) throws IOException {
        var output = Commands.run(command, environment, line -> {});
        return new Result(output.exitCode(), output.stdout());
    }
}
