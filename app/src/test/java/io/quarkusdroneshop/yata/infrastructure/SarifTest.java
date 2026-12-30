package io.quarkusdroneshop.yata.infrastructure;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.infrastructure.web.Sarif;
import org.junit.jupiter.api.Test;

class SarifTest {

    @Test
    void 今ある指摘だけを出し_重大度を対応させる() throws Exception {
        var json = new ObjectMapper();
        var diff = json.readTree("""
                {"added":[{"engine":"e","finding":{"checkId":"A","severity":"HIGH","location":"x","summary":"s","fingerprint":"1"}}],
                 "resolved":[{"engine":"e","finding":{"checkId":"B","severity":"LOW","location":"y","summary":"t","fingerprint":"2"}}]}
                """);
        var results = json.valueToTree(Sarif.of(diff)).path("runs").path(0).path("results");
        assertEquals(1, results.size());
        assertEquals("error", results.path(0).path("level").asText());
    }
}
