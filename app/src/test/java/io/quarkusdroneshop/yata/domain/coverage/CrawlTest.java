package io.quarkusdroneshop.yata.domain.coverage;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.junit.jupiter.api.Test;

class CrawlTest {

    @Test
    void countsChangesAndDrops() {
        assertEquals(new Crawl(1, 1, 100, true), Crawl.compare(List.of("a", "b"), 100, List.of("a", "c"), 2, 2));
        assertEquals(new Crawl(0, 0, 100, false), Crawl.compare(null, null, List.of("a"), 1, 1));
        assertEquals(new Crawl(0, 0, 90, true), Crawl.compare(List.of("a"), 100, List.of("a"), 9, 10));
    }
}
