package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class ZapRulesTest {

    // "abc" の SHA-256
    private static final String HASH = "SHA-256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private static final String SOURCE = "https://github.com/zaproxy/zap-extensions/releases/download/";

    private static byte[] list(String source) {
        StringBuilder xml = new StringBuilder("<ZAP>");
        for (String name : new String[] {"pscanrules", "retire"}) {
            String file = name + "-release-2.zap";
            xml.append("<addon_").append(name).append("><version>2</version><file>").append(file)
                    .append("</file><url>").append(source).append("v2/").append(file).append("</url><hash>")
                    .append(HASH).append("</hash><size>3</size></addon_").append(name).append(">");
        }
        return xml.append("</ZAP>").toString().getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void acceptsOnlyTheOfficialSource() throws IOException {
        assertEquals(2, ZapRules.releases(list(SOURCE)).size());
        assertThrows(IOException.class, () -> ZapRules.releases(list("https://example.com/")));
    }

    @Test
    void rejectsContentThatDoesNotMatchTheList() throws IOException {
        ZapRules.Release release = ZapRules.releases(list(SOURCE)).get(0);
        assertDoesNotThrow(() -> ZapRules.verify(release, "abc".getBytes(StandardCharsets.UTF_8)));
        assertThrows(IOException.class, () -> ZapRules.verify(release, "abd".getBytes(StandardCharsets.UTF_8)));
    }
}
