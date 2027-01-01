package io.quarkusdroneshop.yata.domain.report;

import io.quarkusdroneshop.yata.domain.finding.Diff;
import io.quarkusdroneshop.yata.domain.finding.OpenFinding;
import io.quarkusdroneshop.yata.domain.verdict.Verdict;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Reach;
import io.quarkusdroneshop.yata.model.Status;
import java.util.List;
import java.util.stream.Collectors;
import java.util.Objects;
import java.util.LinkedHashMap;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Map;
import java.util.TreeMap;

/** A4 で印刷できる HTML。エンジンから来た文字はすべて逃がす。 */
public final class Report {

    private static final Map<String, String> SEVERITY = Map.of("HIGH", "高", "MEDIUM", "中", "LOW", "低");
    private static final List<String> LEVELS = List.of("HIGH", "MEDIUM", "LOW");
    private static final String TITLE = "<h1>Yata Security Insight 診断レポート</h1>";

    private Report() {}

    /** 同じ種類 (確認、ルール、コンポーネント、CVE) の指摘をまとめたもの。 */
    private record Group(Finding first, List<String[]> places) {
        int level() {
            return LEVELS.indexOf(first.severity());
        }
    }

    public static String html(String number, String target, String evaluatedAt, Verdict verdict, Diff diff,
                              List<EngineResult> results) {
        String startedAt = results.stream().map(EngineResult::startedAt).filter(Objects::nonNull).sorted()
                .findFirst().orElse("-");
        List<Group> groups = groups(diff);
        StringBuilder h = new StringBuilder("""
                <!DOCTYPE html>
                <html lang="ja"><head><meta charset="UTF-8">
                <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
                <title>Yata Security Insight レポート</title>
                <style>
                @page { size: A4; margin: 15mm }
                * { -webkit-print-color-adjust: exact; print-color-adjust: exact }
                body { font-family: system-ui, sans-serif; font-size: 12px; line-height: 1.6; color: #1a1a1a; max-width: 180mm; margin: auto }
                h1 { font-size: 26px; line-height: 1.3 } h2 { font-size: 16px; border-bottom: 2px solid #1b2a44; padding-bottom: 3px; margin-top: 28px }
                table { width: 100%; border-collapse: collapse; table-layout: fixed }
                th, td { border: 1px solid #ccd3dc; padding: 4px 7px; text-align: left; vertical-align: top; overflow-wrap: anywhere }
                th { background: #eef2f7 }
                .cover { min-height: 240mm; padding: 20mm 0; box-sizing: border-box; break-after: page }
                .verdict { font-size: 22px; font-weight: bold; border: 2px solid; padding: 6px 12px; display: inline-block }
                .counts { display: flex; gap: 10px } .counts div { flex: 1; text-align: center; border: 1px solid; border-radius: 6px; padding: 8px }
                .counts b { display: block; font-size: 28px; line-height: 1.2 }
                .HIGH { color: #9b1c1c; background: #fdeaea } .MEDIUM { color: #92500a; background: #fff3dc } .LOW { color: #334e68; background: #eef2f7 }
                .finding { border: 1px solid #ccd3dc; border-radius: 6px; margin: 12px 0; break-inside: avoid-page }
                .finding h3 { margin: 0; padding: 6px 10px; background: #eef2f7; font-size: 13px }
                .finding.major h3 { font-size: 16px }
                .finding > div { padding: 2px 10px 8px } .finding dt { font-weight: bold; color: #1b57b8 } .finding dd { margin: 0 0 4px }
                .tag { border-radius: 4px; padding: 1px 8px; font-weight: bold; margin-right: 6px }
                tr.major td { font-weight: bold; font-size: 14px }
                </style></head><body>
                <section class="cover">
                """);
        h.append(TITLE).append("<p>対象: ").append(text(target)).append("</p><table>");
        row(h, "レポート番号", number);
        row(h, "診断の開始", startedAt);
        row(h, "判定日時", evaluatedAt);
        row(h, "ルールのバージョン", verdict.policyVersion());
        h.append("</table></section>");

        h.append("<h2>まとめ</h2><p class=\"verdict\">").append(text(verdict.outcome().label())).append("</p>");
        list(h, verdict.reasons());
        h.append("<div class=\"counts\">");
        for (String level : LEVELS) {
            h.append("<div class=\"").append(level).append("\">").append(SEVERITY.get(level)).append("<b>")
                    .append(verdict.severityCounts().get(level)).append("</b>件</div>");
        }
        h.append("</div><p>同じ種類をまとめると ").append(groups.size()).append(" 項目です。新規 ")
                .append(diff.added().size()).append(" 件、継続 ").append(diff.continuing().size()).append(" 件、未確認 ")
                .append(diff.unconfirmed().size()).append(" 件、解消 ").append(diff.resolved().size()).append(" 件。</p>");
        h.append("<h2>優先して直すもの</h2>");
        if (groups.isEmpty()) {
            h.append("<p>指摘はありません。調べた範囲で見つからなかったという意味です。</p>");
        } else {
            h.append("<table><tr><th style=\"width:9%\">番号</th><th style=\"width:11%\">重要度</th><th>内容</th>")
                    .append("<th style=\"width:12%\">場所の数</th></tr>");
            for (int i = 0; i < Math.min(5, groups.size()); i++) {
                Group g = groups.get(i);
                row(h, id(i), SEVERITY.get(g.first().severity()), name(g.first()), String.valueOf(g.places().size()));
            }
            h.append("</table>");
        }

        h.append("<h2>指摘の詳細</h2>");
        if (groups.isEmpty()) {
            h.append("<p>ありません。</p>");
        }
        for (int i = 0; i < groups.size(); i++) {
            detail(h, id(i), groups.get(i));
        }
        if (!diff.resolved().isEmpty()) {
            h.append("<h2>解消した指摘</h2><table><tr><th style=\"width:11%\">重要度</th><th>内容</th><th>場所</th></tr>");
            diff.resolved().forEach(o -> row(h, SEVERITY.get(o.finding().severity()), name(o.finding()),
                    o.finding().location()));
            h.append("</table>");
        }

        reach(h, results);

        scope(h, verdict, results);

        h.append("<h2>確認の一覧</h2><table><tr><th>確認</th><th>状態</th><th>理由</th></tr>");
        for (CheckResult c : verdict.checks()) {
            row(h, c.id(), c.status().name(), c.reason() == null ? "" : c.reason());
        }
        h.append("</table><h2>使ったエンジン</h2><table><tr><th>エンジン (バージョン)</th><th>実行日時</th>")
                .append("<th>脆弱性情報の日付</th></tr>");
        for (EngineResult r : results) {
            row(h, r.engine() + " (" + r.engineVersion() + ")", r.startedAt(),
                    r.feedDate() == null ? "-" : r.feedDate());
        }
        return h.append("</table></body></html>\n").toString();
    }

    private static List<Group> groups(Diff diff) {
        Map<String, Group> groups = new LinkedHashMap<>();
        add(groups, diff.added(), "新規");
        add(groups, diff.continuing(), "継続");
        add(groups, diff.unconfirmed(), "未確認");
        List<Group> sorted = new ArrayList<>(groups.values());
        sorted.forEach(g -> g.places().sort((a, b) -> a[0].compareTo(b[0])));
        sorted.sort((a, b) -> a.level() != b.level() ? a.level() - b.level() : b.places().size() - a.places().size());
        return sorted;
    }

    private static void add(Map<String, Group> groups, List<OpenFinding> findings, String state) {
        for (OpenFinding o : findings) {
            Finding f = o.finding();
            String key = f.severity() + "\n" + f.checkId() + "\n" + name(f) + "\n" + f.evidence().get("cve");
            groups.computeIfAbsent(key, k -> new Group(f, new ArrayList<>())).places()
                    // 利用者が違う指摘は同じ場所になるので、利用者を添える
                    .add(new String[] {place(f), state});
        }
    }

    /** 指摘の詳細の「該当する場所」の書き方。 */
    public static String place(Finding f) {
        return f.evidence().containsKey("principal")
                            ? f.location() + " (利用者: " + f.evidence().get("principal") + ")" : f.location();
    }

    public static String name(Finding f) {
        StringBuilder name = new StringBuilder(f.summary());
        for (String key : new String[] {"rule", "component", "cve"}) {
            Object value = f.evidence().get(key);
            // 画面の指摘の component はルールの番号なので、名前があるときは出さない
            if (value != null && !(key.equals("component") && f.evidence().containsKey("rule"))) {
                name.append(" / ").append(value);
            }
        }
        return name.toString();
    }

    private static String id(int index) {
        return String.format("F%02d", index + 1);
    }

    private static void detail(StringBuilder h, String id, Group g) {
        Finding f = g.first();
        Guidance guide = Guidance.of(f.checkId());
        h.append("<div class=\"finding").append(g.level() < 2 ? " major" : "").append("\"><h3>").append(id)
                .append(" <span class=\"tag ").append(f.severity()).append("\">").append(SEVERITY.get(f.severity()))
                .append("</span>").append(text(name(f))).append("</h3><div><dl>");
        term(h, "概要", guide.about());
        term(h, "想定される影響", guide.impact());
        term(h, "直し方", guide.fix());
        term(h, "分類", guide.cwe() == null ? f.checkId()
                : f.checkId() + "、" + guide.cwe() + "、OWASP Top 10 (2021) " + guide.owasp());
        Map<String, Object> evidence = new TreeMap<>(f.evidence());
        evidence.keySet().removeAll(List.of("rule", "component", "cve"));
        if (!evidence.isEmpty()) {
            term(h, "根拠", evidence.entrySet().stream().map(e -> e.getKey() + ": " + e.getValue())
                    .collect(Collectors.joining("、")));
        }
        // 番号の形を確かめてから、そのまま URL に入れる
        if (f.evidence().get("cve") instanceof String cve && cve.matches("CVE-\\d{4}-\\d{4,}")) {
            h.append("<dt>参照</dt><dd><a href=\"https://nvd.nist.gov/vuln/detail/").append(cve)
                    .append("\" target=\"_blank\" rel=\"noopener noreferrer\">NVD: ").append(cve).append("</a></dd>");
        }
        h.append("</dl><table><tr><th>該当する場所</th><th style=\"width:14%\">差分</th></tr>");
        g.places().forEach(p -> row(h, p[0], p[1]));
        h.append("</table></div></div>");
    }

    private static void term(StringBuilder h, String term, String value) {
        h.append("<dt>").append(term).append("</dt><dd>").append(text(value)).append("</dd>");
    }

    /** 役割ごとの到達の一覧。期待と違う組を先に並べる。 */
    private static void reach(StringBuilder h, List<EngineResult> results) {
        List<Reach> cells = results.stream().flatMap(r -> r.reach().stream())
                .sorted(Comparator.comparingInt(Report::order).thenComparing(Reach::resource).thenComparing(Reach::role))
                .toList();
        if (cells.isEmpty()) {
            return;
        }
        h.append("<h2>到達の一覧</h2><table><tr><th>資源</th><th>役割</th><th>期待</th><th>実際</th><th>結果</th></tr>");
        for (Reach c : cells) {
            row(h, c.resource() + (c.pii() ? " (個人情報)" : ""), c.role(), access(c.mayRead(), c.read() != null && c.write() == null ? null : c.mayWrite(), "未定"),
                    access(c.read(), c.write(), "試せていない"),
                    List.of("許可外で届く", "届くはずが届かない", "試せていない", "未定", "期待どおり").get(order(c)));
        }
        h.append("</table>");
    }

    private static int order(Reach c) {
        if (c.read() == null) {
            return 2;
        }
        if (c.mayRead() == null) {
            return 3;
        }
        // 書き込みを試していない組は、読み取りだけを比べる
        boolean write = Boolean.TRUE.equals(c.write());
        if (c.read() && !c.mayRead() || write && !c.mayWrite()) {
            return 0;
        }
        return !c.read() && c.mayRead() || c.write() != null && !write && c.mayWrite() ? 1 : 4;
    }

    private static String access(Boolean read, Boolean write, String unknown) {
        if (read == null) {
            return unknown;
        }
        if (write == null) {
            return read ? "読める" : "読めない";
        }
        return read && write ? "読み書き" : read ? "読むだけ" : write ? "書くだけ" : "なし";
    }

    private static void scope(StringBuilder h, Verdict verdict, List<EngineResult> results) {
        List<String> done = new ArrayList<>();
        List<String> not = new ArrayList<>();
        for (EngineResult r : results) {
            if (r.coverage() != null) {
                done.add("画面: " + r.coverage().examined() + " / " + r.coverage().total()
                        + " 画面の応答を受動的に検査しました");
                r.coverage().missed().forEach(m -> not.add("調べられなかった画面: " + m));
                r.coverage().excluded().forEach(e -> not.add("除外した指定: " + e));
                not.add("画面: SQL インジェクションやクロスサイトスクリプティングなどの攻撃型の試験はしていません");
                not.add("画面: フォームの送信とボタンの操作はしていません。他の利用者のデータを見られるか (認可) も調べていません");
            } else if (r.engine().equals("trivy")) {
                done.add("イメージ: コンポーネントの既知の脆弱性、OS のサポート期限、秘密の値を調べました");
                not.add("イメージ: 自分で書いたプログラムの欠陥は調べていません");
            } else if (r.engine().equals("api-probe")) {
                done.add("API: 保存した " + r.scope().size() + " 件を、役割ごとに参照 (GET) だけで呼びました");
                not.add("API: 保存していない API、更新と削除の操作、入力の値を変える試験はしていません");
            } else if (r.engine().equals("mcp-probe")) {
                done.add("MCP: 役割ごとに接続して、ツールの一覧と説明文を調べました");
                not.add("MCP: ツールの実行、入力の値を変える試験、リソースとプロンプトは調べていません");
            } else if (r.engine().equals("postgres-probe")) {
                done.add("Postgres: 認証、暗号化、設定した表の権限を調べました (表の中身は読んでいません)");
                r.subjects().forEach(x -> done.add("Postgres の期待値: " + x));
                not.add("Postgres: 設定していない表、行や列の単位の権限は調べていません");
            } else if (r.engine().equals("iceberg-probe")) {
                done.add("Iceberg: カタログの認証と、設定した表の読み取りの権限を調べました (データは読んでいません)");
                not.add("Iceberg: 書き込みの権限と、ストレージを直接読めるかは調べていません");
            } else if (r.engine().equals("cosign")) {
                done.add("イメージ: 署名を確かめました");
            } else {
                done.add("Kafka: 認証、認可、暗号化、スキーマを、設定したトピックと利用者で試しました");
                not.add("Kafka: 設定していないトピックと利用者は調べていません");
            }
        }
        verdict.notApplicable().forEach(n -> not.add("適用外: " + n));
        verdict.checks().stream().filter(c -> c.status() == Status.ERROR || c.status() == Status.NOT_RUN)
                .forEach(c -> not.add("実施できなかった確認: " + c.id() + " " + (c.reason() == null ? "" : c.reason())));
        h.append("<h2>調べた範囲</h2>");
        list(h, done);
        h.append("<h2>調べていない範囲</h2>");
        list(h, not);
    }

    /** 表示する時に、付けた名前を見出しにする。以前の形のレポートには「高」「中」の強調も足す。保存した本文は変えない。 */
    public static String decorate(String html, String name) {
        boolean old = !html.contains("<section class=\"cover\">");
        String out = !old ? html : html
                .replace("</style>", "tr.major td { font-weight: bold; font-size: 15px }\n</style>")
                .replace("<tr><td>高</td>", "<tr class=\"major\"><td>高</td>")
                .replace("<tr><td>中</td>", "<tr class=\"major\"><td>中</td>");
        String title = old ? "<h1>Yata Security Insight レポート</h1>" : TITLE;
        String sub = old ? "Yata Security Insight レポート" : "Yata Security Insight 診断レポート";
        // 高は赤、中はオレンジ。判定は色で塗る。以前のレポートにも効くように、表示の時に足す
        out = out.replace("</style>", """
                .cover { display: flex; flex-direction: column } .cover > table { margin-top: auto }
                td.sh { color: #c0261b; font-weight: bold } td.sm { color: #d96500; font-weight: bold }
                p.verdict.bad { background: #c0261b; border-color: #c0261b; color: #fff; font-size: 28px }
                p.verdict.good { background: #1a7f4b; border-color: #1a7f4b; color: #fff; font-size: 28px }
                </style>""")
                .replace("<td>高</td>", "<td class=\"sh\">高</td>").replace("<td>中</td>", "<td class=\"sm\">中</td>");
        for (Verdict.Outcome o : Verdict.Outcome.values()) {
            String tone = switch (o) {
                case FAIL, REFERENCE_PROBLEM -> " bad";
                case PASS, REFERENCE_OK -> " good";
                case UNDETERMINED, REFERENCE_UNDETERMINED -> "";
            };
            out = out.replace("<p class=\"verdict\">" + o.label() + "</p>",
                    "<p class=\"verdict" + tone + "\">" + o.label() + "</p>");
        }
        return name == null || name.isBlank() ? out
                : out.replace(title, "<h1>" + text(name) + "</h1>\n<p>" + sub + "</p>");
    }

    /**
     * 修正の連絡がある指摘の、表示する時点の状態を足し、指摘の所にも印を付ける。
     * 行は 重要度、内容、場所、連絡、ひと言、状態、見出しの名前 ({@link #name})、該当する場所 ({@link #place})。
     */
    public static String withFixes(String html, String date, List<String[]> rows) {
        if (rows.isEmpty()) {
            return html;
        }
        StringBuilder h = new StringBuilder("<h2>修正の連絡の状態 (").append(text(date)).append(" 時点)</h2>")
                .append("<table><tr><th>重要度</th><th>内容</th><th>場所</th><th>連絡</th><th>対応の内容</th><th>状態</th></tr>");
        for (String[] cells : rows) {
            h.append("<tr>");
            for (int i = 0; i < Math.min(6, cells.length); i++) {
                String cell = i == 0 ? SEVERITY.getOrDefault(cells[0], cells[0]) : cells[i];
                h.append("<td>").append(text(cell)).append("</td>");
            }
            h.append("</tr>");
        }
        h.append("</table>");
        html = mark(html, rows);
        int at = html.indexOf("<h2>優先して直すもの</h2>");
        if (at < 0) {
            at = html.lastIndexOf("</body>");
        }
        return at < 0 ? html + h : html.substring(0, at) + h + html.substring(at);
    }

    /** 同じ場所に別の指摘があるので、重要度と名前が同じ指摘の中だけに印を付ける。 */
    private static String mark(String html, List<String[]> rows) {
        Map<String, List<String[]>> groups = new LinkedHashMap<>();
        rows.stream().filter(r -> r.length > 7)
                .forEach(r -> groups.computeIfAbsent(r[0] + "\n" + r[6], k -> new ArrayList<>()).add(r));
        for (List<String[]> group : groups.values()) {
            String name = text(group.get(0)[6]);
            String head = "<span class=\"tag " + group.get(0)[0] + "\">" + SEVERITY.get(group.get(0)[0]) + "</span>" + name
                    + "</h3>";
            int from = html.indexOf(head);
            if (from < 0) {
                continue;
            }
            int to = html.indexOf("<div class=\"finding", from);
            to = to < 0 ? html.length() : to;
            String block = html.substring(from, to);
            String states = group.stream().map(r -> r[5]).distinct().collect(Collectors.joining("、"));
            block = block.replace(head, head.replace("</h3>", badge(states + " " + group.size() + " 件") + "</h3>"));
            for (String[] r : group) {
                block = block.replace("<td>" + text(r[7]) + "</td>", "<td>" + text(r[7]) + badge(r[5]) + "</td>");
            }
            html = html.substring(0, from) + block + html.substring(to);
            // 優先して直すものの一覧の内容にも付ける
            html = html.replace("<td>" + name + "</td>", "<td>" + name + badge("修正の連絡あり") + "</td>");
        }
        return html;
    }

    private static String badge(String label) {
        return " <span style=\"border:1px solid currentColor;border-radius:4px;padding:0 4px;font-size:85%;white-space:nowrap\">"
                + text(label) + "</span>";
    }

    private static void list(StringBuilder h, List<String> items) {
        h.append("<ul>");
        items.forEach(i -> h.append("<li>").append(text(i)).append("</li>"));
        h.append(items.isEmpty() ? "<li>なし</li></ul>" : "</ul>");
    }

    private static void row(StringBuilder h, String... cells) {
        h.append(cells.length > 1 && (cells[1].equals("高") || cells[1].equals("中")) ? "<tr class=\"major\">" : "<tr>");
        for (String cell : cells) {
            h.append("<td>").append(text(cell)).append("</td>");
        }
        h.append("</tr>");
    }

    static String text(String value) {
        return value == null ? "" : value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }
}
