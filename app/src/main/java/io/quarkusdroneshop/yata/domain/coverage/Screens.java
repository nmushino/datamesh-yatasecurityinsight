package io.quarkusdroneshop.yata.domain.coverage;

import io.quarkusdroneshop.yata.model.Coverage;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * 調べた画面の割合 = 調べた画面 ÷ (見つけた画面 + 登録した画面 − 除外)。
 * 画面はパスで数え、数字や UUID の部分は {id} にまとめる。
 */
public final class Screens {

    /** SEEN は中身を調べた、REFUSED は見られなかった、OTHER は画面ではない (別の場所への移動、404、画像など)。 */
    public enum State { SEEN, REFUSED, OTHER }

    public record Visit(String path, State state) {}

    public record Exclusion(String pattern, String reason, String approvedBy) {}

    private static final Pattern ID = Pattern.compile(
            "(?<=/)(\\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?=/|$)");

    private Screens() {}

    public static String normalize(String path) {
        return ID.matcher(path.isEmpty() ? "/" : path).replaceAll("{id}");
    }

    /**
     * @param linked     画面の中のリンクで見つけたパス
     * @param registered 登録した画面の一覧
     */
    public static Coverage coverage(List<Visit> visits, List<String> linked, List<String> registered,
                                    List<Exclusion> exclusions) {
        Set<String> seen = new TreeSet<>();
        Set<String> refused = new TreeSet<>();
        Set<String> other = new TreeSet<>();
        for (Visit v : visits) {
            if (excluded(v.path(), exclusions)) {
                continue;
            }
            (v.state() == State.SEEN ? seen : v.state() == State.REFUSED ? refused : other)
                    .add(normalize(v.path()));
        }
        Set<String> all = new TreeSet<>(seen);
        all.addAll(refused);
        linked.stream().filter(p -> !excluded(p, exclusions)).map(Screens::normalize)
                .filter(p -> !other.contains(p)).forEach(all::add);
        // 登録した画面は、移動や 404 でも「調べられなかった」に数える
        registered.stream().filter(p -> !excluded(p, exclusions)).map(Screens::normalize).forEach(all::add);
        List<String> missed = all.stream().filter(p -> !seen.contains(p)).toList();
        List<String> reasons = new ArrayList<>();
        exclusions.forEach(e -> reasons.add(e.pattern() + " (理由: " + e.reason() + "、承認: " + e.approvedBy() + ")"));
        return new Coverage(seen.size(), all.size(), missed, reasons);
    }

    private static boolean excluded(String path, List<Exclusion> exclusions) {
        return exclusions.stream().anyMatch(e -> Pattern.matches(e.pattern(), path));
    }
}
