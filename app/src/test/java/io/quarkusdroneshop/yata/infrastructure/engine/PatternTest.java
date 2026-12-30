package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class PatternTest {

    @Test
    void 狭い型を使い_指定済みと危ない名前は当てはめない() {
        var wide = new PostgresScan.Table("public.*", false, List.of("a"), List.of());
        var narrow = new PostgresScan.Table("public.sales_*", false, List.of("b"), List.of());
        var added = PostgresScan.expand(List.of(wide, narrow),
                Set.of("public.sales_1", "public.fixed", "public.x') or 1=1 --"), Set.of("public.fixed"));
        assertEquals(1, added.size());
        assertEquals(List.of("b"), added.get(0).read());
    }
}
