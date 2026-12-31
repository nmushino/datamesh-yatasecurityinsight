package io.quarkusdroneshop.yata.infrastructure.engine;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.StringReader;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

/**
 * OpenSCAP の結果 (XCCDF の results、または ARF) を取り込む。Compliance Operator の ARF も同じ形。
 * ルールの識別子、題名、重要度だけを読む。検査の出力 (サーバーの値を含むことがある) は読まない。
 */
public final class OpenScap {

    private static final String ENGINE = "openscap";
    private static final String CHECK = "OS-BASELINE";

    private record Result(String rule, String severity, String result) {}

    private OpenScap() {}

    public static EngineResult parse(String xml, String mode) {
        Map<String, String> titles = new HashMap<>();
        Map<String, String> severities = new HashMap<>();
        List<Result> results = new ArrayList<>();
        String host = null;
        String profile = "default";
        String endTime = null;
        int testResults = 0;
        XMLInputFactory factory = XMLInputFactory.newInstance();
        // 外部の参照を読ませない
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        try {
            XMLStreamReader in = factory.createXMLStreamReader(new StringReader(xml));
            String rule = null;
            boolean inTest = false;
            String idref = null;
            String severity = null;
            while (in.hasNext()) {
                int event = in.next();
                if (event == XMLStreamConstants.END_ELEMENT) {
                    switch (in.getLocalName()) {
                        case "Rule" -> rule = null;
                        case "TestResult" -> inTest = false;
                        default -> { }
                    }
                    continue;
                }
                if (event != XMLStreamConstants.START_ELEMENT
                        || in.getNamespaceURI() == null || !in.getNamespaceURI().contains("xccdf")) {
                    continue;
                }
                switch (in.getLocalName()) {
                    case "Rule" -> {
                        rule = in.getAttributeValue(null, "id");
                        severities.put(rule, in.getAttributeValue(null, "severity"));
                    }
                    case "title" -> {
                        if (rule != null) {
                            titles.putIfAbsent(rule, in.getElementText().strip());
                        }
                    }
                    case "TestResult" -> {
                        testResults++;
                        inTest = true;
                        endTime = in.getAttributeValue(null, "end-time");
                    }
                    case "target" -> {
                        if (inTest && host == null) {
                            host = in.getElementText().strip();
                        }
                    }
                    case "profile" -> {
                        if (inTest) {
                            profile = in.getAttributeValue(null, "idref");
                        }
                    }
                    case "rule-result" -> {
                        idref = in.getAttributeValue(null, "idref");
                        severity = in.getAttributeValue(null, "severity");
                    }
                    case "result" -> {
                        if (inTest && idref != null) {
                            results.add(new Result(idref, severity, in.getElementText().strip()));
                            idref = null;
                        }
                    }
                    default -> { }
                }
            }
        } catch (XMLStreamException e) {
            throw new IllegalArgumentException("XML を読めません");
        }
        if (testResults != 1 || host == null || results.isEmpty() || endTime == null) {
            throw new IllegalArgumentException("OpenSCAP の結果 (XCCDF の results か ARF、検査1回分) ではありません");
        }
        List<Finding> findings = new ArrayList<>();
        int passed = 0;
        int errors = 0;
        int unchecked = 0;
        for (Result r : results) {
            switch (r.result()) {
                case "pass", "fixed" -> passed++;
                case "error", "unknown" -> errors++;
                case "notchecked" -> unchecked++;
                case "fail" -> {
                    String level = r.severity() != null ? r.severity() : severities.get(r.rule());
                    String id = r.rule().replace("xccdf_org.ssgproject.content_rule_", "");
                    Map<String, Object> evidence = new LinkedHashMap<>();
                    evidence.put("component", id);
                    findings.add(Finding.of(ENGINE, CHECK, "high".equals(level) ? "HIGH"
                            : "medium".equals(level) ? "MEDIUM" : "LOW", "host://" + host + "#" + id,
                            titles.getOrDefault(r.rule(), "基準に合わない設定があります"), evidence));
                }
                default -> { }
            }
        }
        // 確かめられなかったルールがあれば、前の指摘を「解消」にしない
        Status status = errors > 0 ? Status.ERROR : !findings.isEmpty() ? Status.FAILED
                : passed > 0 ? Status.PASSED : Status.NOT_RUN;
        String reason = "合格 " + passed + "、不合格 " + findings.size() + "、エラー " + errors + "、手で確認 " + unchecked;
        return new EngineResult(ENGINE, "unknown", null, mode, time(endTime),
                List.of(new CheckResult(CHECK, status, reason)), findings,
                List.of("openscap:" + host + ":" + profile), List.of(host));
    }

    private static String time(String value) {
        try {
            return OffsetDateTime.parse(value).toString();
        } catch (DateTimeParseException e) {
            return LocalDateTime.parse(value).atZone(ZoneId.systemDefault()).toOffsetDateTime().toString();
        }
    }
}
