package io.quarkusdroneshop.yata.domain.pii;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 応答の本文から、日本の個人情報らしい値を数える。返すのは種類と件数だけで、値は返さない。
 * 見落としより誤りを減らすため、見出し (氏名、マイナンバー) や番地など、手がかりのある形だけを数える。
 */
public final class JapanesePii {

    public record Hit(String kind, String severity, int count) {}

    private static final Pattern ESCAPE = Pattern.compile("\\\\u([0-9a-fA-F]{4})");
    private static final Pattern NUMBER = Pattern.compile("(?<![0-9-])(?<![0-9] )\\d{4}([ -]?)\\d{4}\\1\\d{4}(?![ ]?[0-9-])");
    private static final Pattern NUMBER_LABEL = Pattern.compile("(?i)マイナンバー|個人番号|my_?number");
    private static final Pattern ADDRESS = Pattern.compile("(?:北海道|東京都|京都府|大阪府|[\\p{IsHan}]{2,3}県)"
            + "[\\p{IsHan}\\p{IsHiragana}\\p{IsKatakana}]{1,12}?[市区町村郡]"
            + "[\\p{IsHan}\\p{IsHiragana}\\p{IsKatakana}ー]{0,16}?[0-9０-９一二三四五六七八九十]{1,4}(?:丁目|番地?|[-−－][0-9０-９])");
    private static final String PART = "[\\p{IsHan}\\p{IsHiragana}\\p{IsKatakana}々ー]{1,5}";
    private static final Pattern NAME = Pattern.compile("(?:(?:氏名|お名前|名前|担当者名?|契約者名?)[\"']?\\s*[:：=]?\\s*[\"']?"
            + PART + "[ 　]" + PART + ")|(?:[\\p{IsHan}]{1,4}[ 　][\\p{IsHan}\\p{IsHiragana}]{1,4}\\s?様)");

    private JapanesePii() {}

    public static List<Hit> find(String body) {
        if (body == null || body.isEmpty()) {
            return List.of();
        }
        String text = text(body);
        int labelled = 0;
        int grouped = 0;
        Matcher number = NUMBER.matcher(text);
        while (number.find()) {
            if (!checkDigit(number.group().replaceAll("\\D", ""))) {
                continue;
            }
            // 桁の合う数字は偶然にもあるので、近くの見出しか、4桁ずつの区切りを手がかりにする
            if (NUMBER_LABEL.matcher(text.substring(Math.max(0, number.start() - 40), number.start())).find()) {
                labelled++;
            } else if (!number.group(1).isEmpty()) {
                grouped++;
            }
        }
        List<Hit> hits = new ArrayList<>();
        if (labelled + grouped > 0) {
            hits.add(new Hit("マイナンバー", labelled > 0 ? "HIGH" : "MEDIUM", labelled + grouped));
        }
        add(hits, "住所", ADDRESS.matcher(text));
        add(hits, "氏名", NAME.matcher(text));
        return hits;
    }

    private static void add(List<Hit> hits, String kind, Matcher m) {
        int count = 0;
        while (m.find()) {
            count++;
        }
        if (count > 0) {
            hits.add(new Hit(kind, "MEDIUM", count));
        }
    }

    /** タグを空白にして、JSON の \\uXXXX を戻す。 */
    private static String text(String body) {
        String plain = ESCAPE.matcher(body).replaceAll(r ->
                Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(r.group(1), 16))));
        return plain.replaceAll("<[^<>]{0,500}>", " ").replaceAll("\\s+", " ");
    }

    /** 個人番号の検査用数字 (総務省令の計算)。 */
    static boolean checkDigit(String digits) {
        if (digits.length() != 12 || digits.chars().distinct().count() == 1) {
            return false;
        }
        int sum = 0;
        for (int n = 1; n <= 11; n++) {
            sum += (digits.charAt(11 - n) - '0') * (n <= 6 ? n + 1 : n - 5);
        }
        int rest = sum % 11;
        return digits.charAt(11) - '0' == (rest <= 1 ? 0 : 11 - rest);
    }
}
