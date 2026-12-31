package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TechScanTest {

    @Test
    void findsLibrariesFromScriptsAndUrls() {
        Map<String, TechScan.Technology> found = new LinkedHashMap<>();
        TechScan.fromScript("/*! jQuery v3.4.1 | (c) */", "/a.js", found);
        TechScan.fromScript("/*! Bootstrap v4.1.0 */", "/b.js", found);
        TechScan.fromUrl("https://cdn.jsdelivr.net/npm/lodash@4.17.11/lodash.min.js", found);
        TechScan.fromUrl("https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.24.0/moment.min.js", found);
        assertEquals("3.4.1", found.get("jquery 3.4.1").version());
        assertEquals("4.1.0", found.get("bootstrap 4.1.0").version());
        assertTrue(found.containsKey("lodash 4.17.11"));
        assertTrue(found.containsKey("moment.js 2.24.0"));
    }
}
