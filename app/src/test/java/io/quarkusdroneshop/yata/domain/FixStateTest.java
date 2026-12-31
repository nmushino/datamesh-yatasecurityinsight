package io.quarkusdroneshop.yata.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.quarkusdroneshop.yata.domain.finding.FixState;
import org.junit.jupiter.api.Test;

class FixStateTest {

    @Test
    void reportAloneIsNotFixed() {
        assertEquals(FixState.REPORTED, FixState.of(false, 5, 5, 5));
    }

    @Test
    void laterScanDecides() {
        assertEquals(FixState.CONFIRMED, FixState.of(true, 6, 5, 6));
        assertEquals(FixState.STILL_PRESENT, FixState.of(false, 6, 5, 6));
        // 後の診断で調べられなかった
        assertEquals(FixState.UNKNOWN, FixState.of(false, 5, 5, 6));
    }
}
