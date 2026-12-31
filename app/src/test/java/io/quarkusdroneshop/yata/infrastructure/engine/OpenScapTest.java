package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class OpenScapTest {

    private static String sample() throws IOException {
        return Files.readString(Path.of("src/test/resources/openscap-results.xml"));
    }

    @Test
    void readsFailedRulesWithoutTheCheckOutput() throws IOException {
        EngineResult r = OpenScap.parse(sample(), "local");
        assertEquals(2, r.findings().size());
        assertEquals("HIGH", r.findings().get(0).severity());
        assertEquals("Disable SSH root login", r.findings().get(0).summary());
        assertEquals("host://sample.example#sshd_disable_root_login", r.findings().get(0).location());
        assertEquals(Status.FAILED, r.checks().get(0).status());
        assertEquals("openscap:sample.example:sample_profile", r.scope().get(0));
    }

    @Test
    void anErrorIsNotAPass() throws IOException {
        EngineResult r = OpenScap.parse(sample().replace("<result>pass</result>", "<result>error</result>"), "local");
        assertEquals(Status.ERROR, r.checks().get(0).status());
    }

    @Test
    void refusesOtherFilesAndExternalReferences() {
        assertThrows(IllegalArgumentException.class, () -> OpenScap.parse("<a/>", "local"));
        assertThrows(IllegalArgumentException.class, () -> OpenScap.parse(
                "<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/hosts\">]><a>&x;</a>", "local"));
    }
}
