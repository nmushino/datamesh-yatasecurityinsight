package io.quarkusdroneshop.yata.domain.pii;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class JapanesePiiTest {

    @Test
    void findsLabelledValuesWithoutReturningThem() {
        String body = "<tr><th>氏名</th><td>見本 太郎</td></tr><p>東京都架空区見本町1丁目2番</p><p>マイナンバー: 123456789018</p>";
        assertEquals(List.of(new JapanesePii.Hit("マイナンバー", "HIGH", 1), new JapanesePii.Hit("住所", "MEDIUM", 1),
                new JapanesePii.Hit("氏名", "MEDIUM", 1)), JapanesePii.find(body));
        assertEquals(1, JapanesePii.find("name=\\u6c0f\\u540d: \\u898b\\u672c \\u82b1\\u5b50").size());
    }

    @Test
    void ignoresNumbersAndWordsWithoutClues() {
        assertTrue(JapanesePii.find("注文番号 123456789018、東京都の天気、利用者 一覧").isEmpty());
        assertTrue(JapanesePii.find("マイナンバー 123456789012").isEmpty());
        // カード番号の一部は数えない
        assertTrue(JapanesePii.find("支払い: 4111 1111 1111 1111").isEmpty());
    }
}
