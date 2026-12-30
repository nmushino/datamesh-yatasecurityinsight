package io.quarkusdroneshop.yata.model;

import java.util.List;

/**
 * 画面の診断で、見つけた画面のうち調べた割合。
 *
 * @param total    見つけた画面と登録した画面の数 (除外を引いた後)
 * @param missed   調べられなかった画面
 * @param excluded 除外した指定。理由と承認者を含む
 */
public record Coverage(int examined, int total, List<String> missed, List<String> excluded, List<Screen> screens) {

    /** next は、この画面のリンクの行き先 (一覧にある画面だけ)。 */
    public record Screen(String path, boolean examined, List<String> next) {}

    public Coverage {
        screens = screens == null ? List.of() : screens; // 以前の結果には一覧がない
    }

    public Coverage(int examined, int total, List<String> missed, List<String> excluded) {
        this(examined, total, missed, excluded, List.of());
    }
}
