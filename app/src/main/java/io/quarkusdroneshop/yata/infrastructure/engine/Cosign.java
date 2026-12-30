package io.quarkusdroneshop.yata.infrastructure.engine;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** {@code cosign verify} で署名を確かめる。イメージは sha256 で指定する。 */
public final class Cosign {

    private static final String ENGINE = "cosign";
    private static final String CHECK = "IMAGE-SIGNATURE";

    private Cosign() {}

    /**
     * @param transparencyLog false なら、公開の記録 (Rekor) への登録を確かめない。手元の試験用の署名に使う。
     *                        正式モードでは指定できない
     */
    public static EngineResult verify(String cosign, String target, String image, Path publicKey,
                                      boolean transparencyLog, String mode) {
        int at = image.indexOf("@sha256:");
        if (at < 0) {
            throw new IllegalArgumentException("イメージは名前@sha256:... で指定してください");
        }
        if (!transparencyLog && !"local".equals(mode)) {
            throw new IllegalArgumentException("正式モードでは、公開の記録の確認を省けません");
        }
        String startedAt = Trivy.now();
        List<String> subjects = List.of(image.substring(at + 1));
        List<Finding> findings = List.of();
        CheckResult check;
        try {
            List<String> command = new ArrayList<>(List.of(cosign, "verify", "--key", publicKey.toString(),
                    "--output", "json"));
            if (!transparencyLog) {
                command.add("--rekor-threshold=0");
            }
            command.addAll(List.of("--", image));
            var output = Commands.run(command);
            if (output.exitCode() == 0) {
                check = new CheckResult(CHECK, Status.PASSED, null);
            } else if (List.of("no signatures found", "no matching signatures", "no matching attestations").stream()
                    .anyMatch(output.stderr()::contains)) {
                check = new CheckResult(CHECK, Status.FAILED, "署名がないか、この鍵では確かめられません");
                findings = List.of(Finding.of(ENGINE, CHECK, "HIGH", "image://" + target, "署名を確かめられない",
                        Map.of()));
            } else {
                check = new CheckResult(CHECK, Status.ERROR, "cosign が失敗しました (終了コード " + output.exitCode() + ")");
            }
        } catch (IOException e) {
            check = new CheckResult(CHECK, Status.ERROR, "cosign を実行できません");
        }
        return new EngineResult(ENGINE, "unknown", null, mode, startedAt, List.of(check), findings,
                List.of("image:" + target), subjects);
    }
}
