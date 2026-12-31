package io.quarkusdroneshop.yata.infrastructure.web;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class CatalogTest {

    @Test
    void readsTagsAndProperties() throws IOException {
        var read = Catalog.read(new ObjectMapper().readTree("""
                {"data":[
                 {"fullyQualifiedName":"pg.shop.sales.orders","extension":{"yataReaders":"app, admin","yataWriters":["app"]}},
                 {"fullyQualifiedName":"pg.shop.sales.customers","columns":[{"tags":[{"tagFQN":"PII.Sensitive"}]}]},
                 {"fullyQualifiedName":"pg.shop.sales.other","tags":[{"tagFQN":"PII.Sensitive"}]}]}"""),
                Set.of("sales.orders", "sales.customers"));
        assertEquals(1, read.assets().size());
        assertEquals(List.of("app", "admin"), read.assets().get(0).readers());
        assertEquals(Set.of("sales.customers"), read.pii());
    }
}
