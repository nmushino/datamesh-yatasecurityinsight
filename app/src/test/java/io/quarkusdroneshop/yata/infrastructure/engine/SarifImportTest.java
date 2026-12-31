package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import org.junit.jupiter.api.Test;

class SarifImportTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    void readsRuleSeverityAndPlaceButNotTheMessage() throws IOException {
        var result = SarifImport.parse(JSON.readTree("""
                {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"sample","rules":[
                  {"id":"R1","shortDescription":{"text":"Hardcoded secret"},"properties":{"security-severity":"9.1"}}]}},
                 "results":[{"ruleId":"R1","message":{"text":"value=abc123"},"locations":[{"physicalLocation":
                  {"artifactLocation":{"uri":"src/a.py"},"region":{"startLine":3}}}]}]}]}"""), "local",
                "2026-12-31T00:00:00+09:00");
        assertEquals("HIGH", result.findings().get(0).severity());
        assertEquals("sarif://sample/src/a.py:3", result.findings().get(0).location());
        assertFalse(result.toString().contains("abc123"));
    }

    @Test
    void aRunWithoutResultsIsNotAPass() {
        assertThrows(IllegalArgumentException.class, () -> SarifImport.parse(JSON.readTree(
                "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"x\"}}}]}"), "local", "-"));
    }
}
