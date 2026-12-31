package io.quarkusdroneshop.yata.domain;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkusdroneshop.yata.domain.access.Access;
import java.util.Set;
import org.junit.jupiter.api.Test;

class AccessProjectTest {

    @Test
    void siteCoversItsProjectsButNotTheOtherWay() {
        Access site = new Access("a", false, true, Set.of("tokyo"));
        Access project = new Access("b", false, true, Set.of("tokyo/pay"));
        assertTrue(site.operates("tokyo/pay") && site.sees("tokyo"));
        assertTrue(project.operates("tokyo/pay"));
        assertFalse(project.sees("tokyo"));
        assertFalse(project.sees("tokyo/payroll"));
        assertFalse(site.sees("tokyo2"));
    }
}

class CrawlUndefinedTest {

    @org.junit.jupiter.api.Test
    void matchesTemplates() {
        org.junit.jupiter.api.Assertions.assertEquals(java.util.List.of("GET /api/x"),
                io.quarkusdroneshop.yata.domain.coverage.Crawl.undefined(
                        java.util.List.of("GET /api/orders/3", "GET /api/x", "GET /index.html"),
                        java.util.List.of("GET /api/orders/{id}")));
    }
}
