package io.quarkusdroneshop.yata.domain;

import static io.quarkusdroneshop.yata.domain.permission.Matrix.Level.ADMIN;
import static io.quarkusdroneshop.yata.domain.permission.Matrix.Level.NONE;
import static io.quarkusdroneshop.yata.domain.permission.Matrix.Level.READ;
import static io.quarkusdroneshop.yata.domain.permission.Matrix.Level.READ_WRITE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.quarkusdroneshop.yata.domain.permission.Matrix;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class MatrixTest {

    private final Matrix matrix = new Matrix(
            List.of(new Matrix.Role("管理者", ADMIN), new Matrix.Role("アプリ", READ_WRITE), new Matrix.Role("分析", READ)),
            List.of(new Matrix.Row("public.orders", false, false, null),
                    new Matrix.Row("public.customers", true, false, null),
                    new Matrix.Row("public.items", false, false, Map.of("分析", NONE)),
                    new Matrix.Row("public.audit", false, true, null)));

    @Test
    void appliesBaseLevelsPersonalDataDefaultAndExceptions() {
        var decided = matrix.decided();
        assertEquals(List.of("管理者", "アプリ", "分析"), decided.get(0).read());
        assertEquals(List.of("管理者", "アプリ"), decided.get(0).write());
        assertEquals(List.of("管理者"), decided.get(1).read());
        assertEquals(List.of("管理者", "アプリ"), decided.get(2).read());
        assertEquals(List.of("public.audit"), matrix.undecided());
    }

    @Test
    void requiresEveryRoleAndSafeTableNames() {
        assertThrows(IllegalArgumentException.class, () -> matrix.check(Set.of("管理者", "アプリ", "分析", "ほか")));
        assertThrows(IllegalArgumentException.class, () -> new Matrix(List.of(new Matrix.Role("a", READ)),
                List.of(new Matrix.Row("public.x;drop", false, false, null))).check(Set.of("a")));
    }
}
