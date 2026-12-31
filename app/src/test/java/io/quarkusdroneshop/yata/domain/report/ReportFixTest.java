package io.quarkusdroneshop.yata.domain.report;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class ReportFixTest {

    private static String block(String name) {
        return "<div class=\"finding\"><h3>F01 <span class=\"tag HIGH\">高</span>" + name
                + "</h3><table><tr><td>api://x</td></tr></table></div>";
    }

    @Test
    void marksOnlyTheReportedFindingEvenAtTheSamePlace() {
        String html = Report.withFixes("<body>" + block("A") + block("B") + "</body>", "2026-12-31",
                List.<String[]>of(new String[] {"HIGH", "B", "api://x", "r", "", "未確認", "B", "api://x"}));
        assertTrue(html.contains("B <span style="));
        assertTrue(html.contains("api://x <span style="));
        assertFalse(html.substring(html.indexOf("高</span>A"), html.lastIndexOf("高</span>B")).contains("api://x <span"));
    }
}
