package io.quarkusdroneshop.yata.domain.permission;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DefinitionTest {

    private static final List<String> ROLES = List.of("app", "admin");

    private static Definition of(Definition.Asset... assets) {
        return new Definition(Map.of("営業", "app"), List.of(assets));
    }

    @Test
    void mapsNamesToRoles() {
        var merged = of(new Definition.Asset("public.orders", false, List.of("営業", "admin"), List.of("admin")))
                .merge(null, ROLES, List.of("public.orders", "public.other"));
        var access = merged.matrix().decided().get(0);
        assertEquals(List.of("app", "admin"), access.read());
        assertEquals(List.of("admin"), access.write());
        assertEquals(List.of("public.other"), merged.matrix().undecided());
    }

    @Test
    void anUnknownNameLeavesTheTableUndecided() {
        var merged = of(new Definition.Asset("public.orders", false, List.of("営業", "経理"), null))
                .merge(null, ROLES, List.of());
        assertEquals(List.of("public.orders"), merged.matrix().undecided());
        assertEquals(List.of("経理"), merged.unmapped());
    }

    @Test
    void showsWhatChanges() {
        var before = List.of(new Matrix.Access("public.orders", false, List.of("admin"), List.of("admin")));
        var merged = of(new Definition.Asset("public.orders", false, List.of("app", "admin"), List.of("admin")))
                .merge(null, ROLES, List.of());
        assertEquals(List.of(new Definition.Change("public.orders", "app が読めるようになる")),
                Definition.changes(before, merged.matrix()));
        assertTrue(Definition.changes(merged.matrix().decided(), merged.matrix()).isEmpty());
    }

    @Test
    void aWriterMustAlsoBeAReader() {
        var definition = of(new Definition.Asset("public.orders", false, List.of(), List.of("app")));
        assertThrows(IllegalArgumentException.class, () -> definition.merge(null, ROLES, List.of()));
    }
}
