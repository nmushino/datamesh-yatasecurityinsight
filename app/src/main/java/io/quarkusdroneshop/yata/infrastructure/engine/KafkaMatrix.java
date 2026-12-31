package io.quarkusdroneshop.yata.infrastructure.engine;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.domain.permission.AclImpact;
import io.quarkusdroneshop.yata.domain.permission.Definition;
import io.quarkusdroneshop.yata.domain.permission.TopicMatrix;
import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Finding;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** KAFKA-AUTHZ-MATRIX: クラスタの ACL を読み、定義と突き合わせる。実際の読み書きは試さない。 */
public final class KafkaMatrix {

    private static final String ENGINE = "kafka-matrix";
    private static final String CHECK = "KAFKA-AUTHZ-MATRIX";
    private static final ObjectMapper JSON = new ObjectMapper();

    private KafkaMatrix() {}

    public static EngineResult run(String classpath, Path config, Definition definition, String mode) {
        String started = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        try {
            JsonNode dump = JSON.readTree(KafkaProbe.acls(classpath, config));
            List<String> topics = new ArrayList<>();
            dump.path("topics").forEach(t -> topics.add(t.asText()));
            List<AclImpact.Acl> acls = JSON.convertValue(dump.path("acls"), new TypeReference<>() {});
            var result = TopicMatrix.compare(topics, acls, definition);
            List<Finding> findings = new ArrayList<>();
            for (var gap : result.gaps()) {
                String verb = gap.operation().equals("READ") ? "読める" : "書ける";
                findings.add(Finding.of(ENGINE, CHECK, gap.extra() ? "HIGH" : "LOW",
                        "kafka://acl/topics/" + gap.topic(),
                        gap.extra() ? "定義にない利用者が" + verb + " ACL がある" : "定義では" + verb + "はずの利用者に ACL がない",
                        Map.of("principal", gap.principal(), "component", gap.operation())));
            }
            // 定義のないトピックがあれば、「合格」にしない
            Status status = !findings.isEmpty() ? Status.FAILED
                    : result.undefined().isEmpty() && !result.defined().isEmpty() ? Status.PASSED : Status.NOT_RUN;
            String reason = "突き合わせ " + result.defined().size() + " トピック、定義のないトピック " + result.undefined().size()
                    + " (接続して試した結果ではありません)";
            return new EngineResult(ENGINE, "1", null, mode, started, List.of(new CheckResult(CHECK, status, reason)),
                    findings, result.defined().stream().map(t -> "matrix:" + t).toList(), List.of());
        } catch (IOException | IllegalArgumentException e) {
            return new EngineResult(ENGINE, "1", null, mode, started,
                    List.of(new CheckResult(CHECK, Status.ERROR, "ACL を読めないか、定義が不正です")), List.of(), List.of(),
                    List.of());
        }
    }
}
