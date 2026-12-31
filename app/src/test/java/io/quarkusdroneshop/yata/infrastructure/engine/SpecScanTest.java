package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import org.junit.jupiter.api.Test;

class SpecScanTest {

    @Test
    void readsGetOperationsAndBuildsUrls() throws IOException {
        var ops = SpecScan.operations(new ObjectMapper().readTree("""
                {"servers":[{"url":"http://x/api/"}],"security":[{"a":[]}],"paths":{
                 "/orders/{id}":{"parameters":[{"name":"id","in":"path"}],"get":{"parameters":[{"name":"q","in":"query"}]}},
                 "/open":{"get":{"security":[]}}, "/write":{"post":{}}}}"""));
        assertEquals(2, ops.size());
        assertEquals(true, ops.get(0).secured());
        assertEquals(false, ops.get(1).secured());
        assertEquals("/api/orders/a%20b", SpecScan.url(ops.get(0), "id", "a b"));
        assertEquals("/api/orders/1?q=-1", SpecScan.url(ops.get(0), "q", "-1"));
    }
}
