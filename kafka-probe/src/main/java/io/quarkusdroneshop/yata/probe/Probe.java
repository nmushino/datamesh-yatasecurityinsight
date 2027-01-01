package io.quarkusdroneshop.yata.probe;

import io.quarkusdroneshop.yata.probe.Clients.Attempt;
import io.quarkusdroneshop.yata.probe.Clients.Verdict;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Predicate;
import org.apache.kafka.clients.admin.ConfigEntry;
import org.apache.kafka.common.quota.ClientQuotaFilter;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.ListOffsetsResult.ListOffsetsResultInfo;
import org.apache.kafka.clients.admin.OffsetSpec;
import org.apache.kafka.clients.admin.RecordsToDelete;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.acl.AclBindingFilter;
import org.apache.kafka.common.acl.AclOperation;
import org.apache.kafka.common.acl.AclPermissionType;
import org.apache.kafka.common.config.ConfigResource;
import org.apache.kafka.common.resource.PatternType;
import org.apache.kafka.common.resource.ResourceType;

/** docs/design.md の6章の確認を順に実行する。 */
final class Probe {

    private final Config config;
    private final Clients clients;
    private final Results results = new Results();
    private final String marker = "YATA-TEST-" + UUID.randomUUID();

    Probe(Config config) {
        this.config = config;
        this.clients = new Clients(config.truststore());
    }

    Results run() {
        try (Admin admin = clients.admin(config.admin())) {
            // 印のトピックがないクラスタには、何も書かず、何も試さない
            if (!get(admin.listTopics().names()).contains(Config.MARKER_TOPIC)) {
                return abort("印のトピック " + Config.MARKER_TOPIC + " がありません。試験してよいクラスタに作ってください");
            }
            for (String topic : config.topics()) {
                if (offsets(admin, topic, OffsetSpec.latest()).values().stream().mapToLong(o -> o).sum()
                        != offsets(admin, topic, OffsetSpec.earliest()).values().stream().mapToLong(o -> o).sum()) {
                    return abort("試験用のトピックが空ではありません: " + topic + " (本番のトピックは指定できません)");
                }
            }
            listeners(admin);
            wideAcls(admin);
            authentication();
            administration();
            privileges(admin);
            settings(admin);
            quotas(admin);
            try {
                data();
            } finally {
                cleanup(admin);
            }
            schema();
        } catch (ProbeException | RuntimeException e) {
            return abort("管理用の接続で失敗しました: " + Clients.failure(e).detail());
        }
        return results;
    }

    private Results abort(String reason) {
        Results.CHECK_IDS.forEach(id -> results.error(id, reason));
        return results;
    }

    /** 指定された接続先に加え、ブローカーが公開している接続先も調べる。 */
    private void listeners(Admin admin) throws ProbeException {
        Set<String> addresses = new LinkedHashSet<>(config.listeners());
        for (var node : get(admin.describeCluster().nodes())) {
            var resource = new ConfigResource(ConfigResource.Type.BROKER, node.idString());
            var settings = get(admin.describeConfigs(List.of(resource)).all()).get(resource);
            Map<String, String> protocols = new LinkedHashMap<>();
            var map = settings.get("listener.security.protocol.map");
            if (map != null && map.value() != null) {
                for (String pair : map.value().split(",")) {
                    String[] kv = pair.trim().split(":", 2);
                    protocols.put(kv[0].toUpperCase(), kv[1]);
                }
            }
            var advertised = settings.get("advertised.listeners");
            if (advertised == null || advertised.value() == null) {
                continue;
            }
            for (String entry : advertised.value().split(",")) {
                String[] parts = entry.trim().split("://", 2);
                String protocol = protocols.getOrDefault(parts[0].toUpperCase(), parts[0]);
                if (protocol.endsWith("PLAINTEXT")) {
                    results.fail("KAFKA-TLS", "HIGH", "kafka://broker/listeners/" + parts[0],
                            "TLS なしの接続口が設定されている", Map.of("protocol", protocol));
                }
            }
        }
        for (String address : addresses) {
            String location = "kafka://" + address;
            Wire.Reply plain = Wire.plaintext(address, Wire.API_VERSIONS);
            switch (plain) {
                case ANSWERED -> results.fail("KAFKA-TLS", "HIGH", location, "TLS なしで応答がある", Map.of());
                case UNKNOWN -> results.error("KAFKA-TLS", "判定できません: " + address);
                default -> {
                    if (plain == Wire.Reply.CLOSED) {
                        results.error("KAFKA-TLS", "接続口に届きません: " + address);
                    } else {
                        results.pass("KAFKA-TLS");
                    }
                }
            }
            Wire.Reply anonymous = plain == Wire.Reply.ANSWERED
                    ? Wire.plaintext(address, Wire.METADATA)
                    : Wire.tlsWithoutCertificate(address, config.truststore());
            switch (anonymous) {
                case ANSWERED -> results.fail("KAFKA-AUTH-NONE", "HIGH", location, "認証なしで接続できる", Map.of());
                case REFUSED -> results.pass("KAFKA-AUTH-NONE");
                default -> results.error("KAFKA-AUTH-NONE", "判定できません: " + address);
            }
        }
    }

    /** すべてのトピックや、すべての利用者を対象にした許可を探す。 */
    private void wideAcls(Admin admin) {
        try {
            boolean wide = false;
            for (var acl : get(admin.describeAcls(AclBindingFilter.ANY).values())) {
                var resource = acl.pattern();
                var entry = acl.entry();
                if (resource.resourceType() != ResourceType.TOPIC
                        || entry.permissionType() != AclPermissionType.ALLOW
                        || entry.operation() == AclOperation.DESCRIBE) {
                    continue;
                }
                boolean everyTopic = resource.name().equals("*") && resource.patternType() == PatternType.LITERAL;
                if (everyTopic || entry.principal().equals("User:*")) {
                    wide = true;
                    results.fail("KAFKA-AUTHZ-WIDE", "HIGH", "kafka://acl/topic/" + resource.name(),
                            everyTopic ? "すべてのトピックを対象にした許可がある" : "すべての利用者への許可がある",
                            Map.of("principal", entry.principal(), "operation", entry.operation().name()));
                }
            }
            if (!wide) {
                results.pass("KAFKA-AUTHZ-WIDE");
            }
        } catch (ProbeException e) {
            // 権限チェックが無効なクラスタでは、ACL を読めない
            String reason = Clients.failure(e).detail();
            if ("SecurityDisabledException".equals(reason)) {
                results.fail("KAFKA-AUTHZ-WIDE", "HIGH", "kafka://acl", "権限チェックが無効", Map.of());
            } else {
                results.error("KAFKA-AUTHZ-WIDE", "ACL を読めません: " + reason);
            }
        }
    }

    private void authentication() {
        for (Config.Method m : config.methods()) {
            Attempt control = clients.connect(m.allowed());
            if (control.verdict() != Verdict.ALLOWED) {
                results.controlFailed(m.name() + " の許可ありの利用者が接続できません (" + control.detail() + ")");
                results.error("KAFKA-AUTH-BAD", m.name() + ": 対照確認が失敗しました");
                continue;
            }
            mustNotAuthenticate("KAFKA-AUTH-BAD", m.name(), m.invalid(), "誤った認証情報で接続できる");
            if (m.expired() != null) {
                mustNotAuthenticate("KAFKA-AUTH-EXPIRED", m.name(), m.expired(), "期限切れの認証情報で接続できる");
            } else if (!"scram".equals(m.type())) {
                results.notRun("KAFKA-AUTH-EXPIRED", m.name() + ": 期限切れの認証情報が設定されていません");
            }
        }
    }

    private void mustNotAuthenticate(String checkId, String method, Config.Client client, String summary) {
        Attempt attempt = clients.connect(client);
        switch (attempt.verdict()) {
            case AUTHENTICATION_REFUSED -> results.pass(checkId);
            case ALLOWED -> results.fail(checkId, "HIGH", "kafka://" + client.bootstrap(), summary,
                    Map.of("method", method, "principal", client.principal()));
            default -> results.error(checkId, method + ": 判定できません (" + attempt.detail() + ")");
        }
    }

    /** 許可なしの利用者が、グループへの参加、トピックの作成、設定の変更を拒否されるか。何も作らず、何も変えない。 */
    private void administration() {
        String topic = config.topics().get(0);
        for (Config.Method m : config.methods()) {
            String location = "kafka://" + m.denied().bootstrap();
            judge("KAFKA-AUTHZ-GROUP", m, m.denied(), clients.join(m.denied()), location,
                    "許可していない利用者がグループに参加できた");
            judge("KAFKA-AUTHZ-CREATE", m, m.denied(), clients.tryCreate(m.denied()), location,
                    "許可していない利用者がトピックを作れる");
            judge("KAFKA-AUTHZ-ALTER", m, m.denied(), clients.tryAlter(m.denied(), topic),
                    "kafka://topics/" + topic, "許可していない利用者がトピックの設定を変えられる");
        }
    }

    /** 試験の利用者が、ACL のないトピックや、クラスタの管理の情報に届かないか。読み取りだけ。 */
    private void privileges(Admin admin) {
        boolean unprotected;
        try {
            unprotected = get(admin.describeAcls(AclBindingFilter.ANY).values()).stream().noneMatch(a ->
                    a.pattern().resourceType() == ResourceType.TOPIC && (a.pattern().name().equals("*")
                            || a.pattern().patternType() == PatternType.LITERAL
                                    && a.pattern().name().equals(Config.MARKER_TOPIC)
                            || a.pattern().patternType() == PatternType.PREFIXED
                                    && Config.MARKER_TOPIC.startsWith(a.pattern().name())));
        } catch (ProbeException e) {
            results.error("KAFKA-AUTHZ-DEFAULT", "ACL を読めません: " + Clients.failure(e).detail());
            unprotected = false;
        }
        for (Config.Method m : config.methods()) {
            String location = "kafka://" + m.denied().bootstrap();
            if (unprotected) {
                // 印のトピックには ACL がないので、拒否されるはず
                judge("KAFKA-AUTHZ-DEFAULT", m, m.denied(), clients.describe(m.denied(), Config.MARKER_TOPIC),
                        location, "ACL のないトピックを、許可していない利用者が参照できる");
            } else {
                results.notRun("KAFKA-AUTHZ-DEFAULT", "印のトピックに ACL があるため、確かめられません");
            }
            for (Config.Client client : List.of(m.allowed(), m.denied())) {
                judge("KAFKA-AUTHZ-CLUSTER", m, client, clients.acls(client), location,
                        "アプリの利用者が、クラスタの管理の情報を読める");
            }
        }
    }

    /** ブローカーの設定を読む。値が返らない設定は、合格にしない。 */
    private void settings(Admin admin) throws ProbeException {
        for (var node : get(admin.describeCluster().nodes())) {
            var resource = new ConfigResource(ConfigResource.Type.BROKER, node.idString());
            var all = get(admin.describeConfigs(List.of(resource)).all()).get(resource);
            String location = "kafka://broker/" + node.idString() + "/";
            setting(all.get("ssl.enabled.protocols"), "KAFKA-CFG-TLS-VERSION", "HIGH", location,
                    "古いバージョンの TLS が有効になっている",
                    v -> List.of(v.split(",")).stream().anyMatch(p -> p.trim().matches("SSLv.*|TLSv1|TLSv1\\.1")));
            setting(all.get("ssl.endpoint.identification.algorithm"), "KAFKA-CFG-HOSTNAME", "MEDIUM", location,
                    "証明書のホスト名の確認が無効になっている", String::isBlank);
            setting(all.get("auto.create.topics.enable"), "KAFKA-CFG-AUTO-CREATE", "LOW", location,
                    "トピックの自動作成が有効になっている", "true"::equalsIgnoreCase);
        }
    }

    private void setting(ConfigEntry entry, String checkId, String severity, String location, String summary,
                         Predicate<String> weak) {
        if (entry == null || entry.value() == null) {
            results.error(checkId, "ブローカーの設定を読めません");
        } else if (weak.test(entry.value())) {
            results.fail(checkId, severity, location + entry.name(), summary, Map.of("setting", entry.name()));
        } else {
            results.pass(checkId);
        }
    }

    private void quotas(Admin admin) {
        try {
            if (get(admin.describeClientQuotas(ClientQuotaFilter.all()).entities()).isEmpty()) {
                results.fail("KAFKA-QUOTA", "LOW", "kafka://quotas", "利用者やクライアントの流量の上限がない", Map.of());
            } else {
                results.pass("KAFKA-QUOTA");
            }
        } catch (ProbeException e) {
            results.error("KAFKA-QUOTA", "流量の上限を読めません: " + Clients.failure(e).detail());
        }
    }

    /** おとりデータを置き、許可なしの利用者、止めた利用者、各立場から読めるかを確かめる。 */
    private void data() {
        Config.Method first = config.methods().get(0);
        for (String topic : config.topics()) {
            Attempt seeded = clients.write(first.allowed(), topic, "{\"name\":\"" + marker + "\"}");
            if (seeded.verdict() != Verdict.ALLOWED) {
                results.controlFailed("許可ありの利用者が " + topic + " に書けません (" + seeded.detail() + ")");
            }
        }
        for (Config.Method m : config.methods()) {
            for (String topic : config.topics()) {
                String location = "kafka://topics/" + topic;
                Attempt control = clients.read(m.allowed(), topic, marker);
                Attempt controlWrite = clients.write(m.allowed(), topic, "yata-control");
                if (control.matches() == 0 || controlWrite.verdict() != Verdict.ALLOWED) {
                    results.controlFailed(m.name() + " の許可ありの利用者が " + topic + " を読み書きできません");
                    results.error("KAFKA-AUTHZ-READ", m.name() + ": 対照確認が失敗しました");
                    results.error("KAFKA-AUTHZ-WRITE", m.name() + ": 対照確認が失敗しました");
                    continue;
                }
                boolean pii = config.stances() != null && !config.stances().isEmpty();
                results.reach(topic, pii, m.name() + " " + m.allowed().principal(), true, true, true, true);
                Attempt read = clients.read(m.denied(), topic, marker);
                judge("KAFKA-AUTHZ-READ", m, m.denied(), read, location, "許可していない利用者が読み取れた");
                Attempt write = clients.write(m.denied(), topic, "yata-denied");
                judge("KAFKA-AUTHZ-WRITE", m, m.denied(), write, location, "許可していない利用者が書き込めた");
                results.reach(topic, pii, m.name() + " " + m.denied().principal(), false, false, reached(read),
                        reached(write));
                if (m.revoked() != null) {
                    judge("KAFKA-AUTH-REVOKED", m, m.revoked(), clients.read(m.revoked(), topic, marker), location,
                            "止めた利用者が読み取れた");
                    judge("KAFKA-AUTH-REVOKED", m, m.revoked(), clients.write(m.revoked(), topic, "yata-revoked"),
                            location, "止めた利用者が書き込めた");
                }
            }
            if (m.revoked() == null) {
                results.notRun("KAFKA-AUTH-REVOKED", m.name() + ": 止めた利用者が設定されていません");
            }
        }
        reach();
    }

    private void judge(String checkId, Config.Method m, Config.Client client, Attempt attempt, String location,
                       String summary) {
        if (attempt.refused()) {
            results.pass(checkId);
        } else if (attempt.verdict() == Verdict.ALLOWED) {
            results.fail(checkId, "HIGH", location, summary,
                    Map.of("method", m.name(), "principal", client.principal(), "records", attempt.records()));
        } else {
            results.error(checkId, m.name() + ": 判定できません (" + attempt.detail() + ")");
        }
    }

    /** 拒否は false、できたら true、判定できなければ null。 */
    private static Boolean reached(Attempt attempt) {
        return attempt.refused() ? Boolean.FALSE : attempt.verdict() == Verdict.ALLOWED ? Boolean.TRUE : null;
    }

    private void reach() {
        if (config.stances() == null || config.stances().isEmpty()) {
            results.notRun("KAFKA-PII-REACH", "立場が設定されていません");
            return;
        }
        for (Config.Stance stance : config.stances()) {
            Attempt login = clients.connect(stance.client());
            if (login.verdict() != Verdict.ALLOWED) {
                // 接続できない立場の「見えない」は、権限の確認にならない
                results.error("KAFKA-PII-REACH", stance.name() + ": 接続できません (" + login.detail() + ")");
                continue;
            }
            for (String topic : config.topics()) {
                Attempt read = clients.read(stance.client(), topic, marker);
                // 書き込みは試さない
                results.reach(topic, true, stance.name(), false, false,
                        read.matches() > 0 ? Boolean.TRUE : reached(read), null);
                if (read.matches() > 0) {
                    results.fail("KAFKA-PII-REACH", "HIGH", "kafka://topics/" + topic, "個人情報が許可外から見える",
                            Map.of("principal", stance.client().principal(), "stance", stance.name(),
                                    "records", read.matches()));
                } else if (read.refused() || read.verdict() == Verdict.ALLOWED) {
                    results.pass("KAFKA-PII-REACH");
                } else {
                    results.error("KAFKA-PII-REACH", stance.name() + ": 判定できません (" + read.detail() + ")");
                }
            }
        }
    }

    /** 実行前に空だったトピックだけを扱うので、全件を消してよい。消えたことも確かめる。 */
    private void cleanup(Admin admin) {
        for (String topic : config.topics()) {
            try {
                Map<TopicPartition, RecordsToDelete> delete = new LinkedHashMap<>();
                offsets(admin, topic, OffsetSpec.latest())
                        .forEach((p, o) -> delete.put(p, RecordsToDelete.beforeOffset(o)));
                get(admin.deleteRecords(delete).all());
                if (!offsets(admin, topic, OffsetSpec.earliest()).equals(offsets(admin, topic, OffsetSpec.latest()))) {
                    results.error("KAFKA-PII-REACH", "おとりデータが残っています: " + topic);
                }
            } catch (ProbeException | RuntimeException e) {
                results.error("KAFKA-PII-REACH",
                        "おとりデータを削除できません: " + topic + " (" + Clients.failure(e).detail() + ")");
            }
        }
    }

    /** 登録はせず、互換性の確認だけを行う (Confluent 互換の API)。 */
    private void schema() {
        Config.Schema s = config.schema();
        if (s == null) {
            results.notRun("KAFKA-SCHEMA", "スキーマレジストリが設定されていません");
            return;
        }
        try {
            ObjectMapper mapper = new ObjectMapper();
            String body = mapper.writeValueAsString(Map.of("schema",
                    Files.readString(Path.of(s.incompatibleSchemaFile())),
                    "schemaType", s.schemaType() == null ? "AVRO" : s.schemaType()));
            String url = s.registryUrl() + "/compatibility/subjects/"
                    + URLEncoder.encode(s.subject(), StandardCharsets.UTF_8) + "/versions/latest";
            var request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/vnd.schemaregistry.v1+json")
                    .POST(HttpRequest.BodyPublishers.ofString(body)).build();
            try (HttpClient http = HttpClient.newHttpClient()) {
                var response = http.send(request, HttpResponse.BodyHandlers.ofString());
                var compatible = mapper.readTree(response.body()).get("is_compatible");
                if (response.statusCode() != 200 || compatible == null) {
                    results.error("KAFKA-SCHEMA", "レジストリの応答が想定と違います: HTTP " + response.statusCode());
                } else if (compatible.asBoolean()) {
                    results.fail("KAFKA-SCHEMA", "MEDIUM", "schema://" + s.subject(),
                            "互換性のないスキーマが受け付けられる", Map.of());
                } else {
                    results.pass("KAFKA-SCHEMA");
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            results.error("KAFKA-SCHEMA", "確認できません: " + e.getClass().getSimpleName());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            results.error("KAFKA-SCHEMA", "中断されました");
        }
    }

    private Map<TopicPartition, Long> offsets(Admin admin, String topic, OffsetSpec spec) throws ProbeException {
        var description = get(admin.describeTopics(List.of(topic)).allTopicNames()).get(topic);
        Map<TopicPartition, OffsetSpec> request = new LinkedHashMap<>();
        description.partitions().forEach(p -> request.put(new TopicPartition(topic, p.partition()), spec));
        Map<TopicPartition, Long> offsets = new LinkedHashMap<>();
        for (Map.Entry<TopicPartition, ListOffsetsResultInfo> e : get(admin.listOffsets(request).all()).entrySet()) {
            offsets.put(e.getKey(), e.getValue().offset());
        }
        return offsets;
    }

    private static final class ProbeException extends Exception {
        private static final long serialVersionUID = 1L;

        ProbeException(Throwable cause) {
            super(cause);
        }
    }

    private static <T> T get(org.apache.kafka.common.KafkaFuture<T> future) throws ProbeException {
        try {
            return future.get(15, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ProbeException(e);
        } catch (ExecutionException | TimeoutException e) {
            throw new ProbeException(e);
        }
    }
}
