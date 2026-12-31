package io.quarkusdroneshop.yata.domain.coverage;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** 巡回だけの回に、前に見えた画面と比べる。 */
public record Crawl(int added, int removed, int percent, boolean notable) {

    /**
     * @param before        前に見えた画面。初めてなら null
     * @param beforePercent 前に調べられた割合。分からなければ null
     */
    public static Crawl compare(List<String> before, Integer beforePercent, List<String> now, int examined, int total) {
        Set<String> added = new HashSet<>(now);
        Set<String> removed = new HashSet<>(before == null ? List.of() : before);
        if (before != null) {
            before.forEach(added::remove);
        } else {
            added.clear();
        }
        now.forEach(removed::remove);
        int percent = total == 0 ? 0 : examined * 100 / total;
        boolean notable = !added.isEmpty() || !removed.isEmpty() || percent < 90
                || beforePercent != null && beforePercent - percent >= 5;
        return new Crawl(added.size(), removed.size(), percent, notable);
    }

    /** now にあって before にない画面。before がなければ空。 */
    public static List<String> only(List<String> now, List<String> before) {
        return before == null ? List.of() : now.stream().filter(s -> !before.contains(s)).toList();
    }

    public String summary() {
        return "巡回: 増えた画面 " + added + "、なくなった画面 " + removed + "、調べた画面 " + percent + "%";
    }
}
