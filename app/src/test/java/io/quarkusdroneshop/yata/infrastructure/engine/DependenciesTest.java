package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DependenciesTest {

    private static Map<String, Object> describe(String packages, String id) throws Exception {
        var json = new ObjectMapper();
        var evidence = new LinkedHashMap<String, Object>();
        new Dependencies(json.readTree("{\"Packages\":" + packages + "}"))
                .describe(json.readTree("{\"PkgID\":\"" + id + "\"}"), evidence);
        return evidence;
    }

    @Test
    void 間接のコンポーネントは連れてきた直接の依存を示す() throws Exception {
        String packages = """
                [{"ID":"app","Name":"app","Relationship":"root","DependsOn":["a"]},
                 {"ID":"a","Name":"web","Relationship":"direct","DependsOn":["b"]},
                 {"ID":"b","Name":"mid","Relationship":"indirect","DependsOn":["c"]},
                 {"ID":"c","Name":"deep","Relationship":"indirect","DependsOn":["b"]}]""";
        assertEquals(Map.of("relation", "indirect", "via", "web"), describe(packages, "c"));
        assertEquals(Map.of("relation", "direct"), describe(packages, "a"));
    }

    @Test
    void OSのコンポーネントは使っているコンポーネントを示し_情報がなければ何も足さない() throws Exception {
        String packages = """
                [{"ID":"curl","Name":"curl","DependsOn":["lib"]},{"ID":"lib","Name":"libcurl"}]""";
        assertEquals(Map.of("relation", "os", "via", "curl"), describe(packages, "lib"));
        assertEquals(Map.of(), describe(packages, "curl"));
    }
}
