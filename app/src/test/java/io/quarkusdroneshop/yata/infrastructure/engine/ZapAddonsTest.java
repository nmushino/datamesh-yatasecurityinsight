package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ZapAddonsTest {

    private static final byte[] PUBLISHED = ("<ZAP><addon_pscanrules><version>80</version></addon_pscanrules>"
            + "<addon_retire><version>0.71.0</version></addon_retire></ZAP>").getBytes(StandardCharsets.UTF_8);

    @Test
    void picksNewestAndReportsOlderOnes() throws IOException {
        var installed = ZapAddons.latest(List.of("pscanrules-release-79.zap", "pscanrules-release-80.zap",
                "retire-release-0.69.0.zap", "commonlib-release-1.45.0.zap"));
        assertEquals(Map.of("pscanrules", "80", "retire", "0.69.0"), installed);
        assertEquals(List.of("retire 0.69.0 → 0.71.0"), ZapAddons.behind(installed, PUBLISHED));
    }
}
