package io.quarkusdroneshop.yata.probe;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.function.Function;
import org.apache.kafka.common.KafkaFuture;
import org.apache.kafka.common.acl.AclBindingFilter;
import java.util.regex.Pattern;
import org.apache.kafka.clients.admin.AlterConfigOp;
import org.apache.kafka.clients.admin.AlterConfigsOptions;
import org.apache.kafka.clients.admin.ConfigEntry;
import org.apache.kafka.clients.admin.CreateTopicsOptions;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.common.config.ConfigResource;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.AuthenticationException;
import org.apache.kafka.common.errors.AuthorizationException;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;

/** Kafka への操作。拒否は、認証エラーか権限エラーが返った場合だけ。時間切れは判定できない。 */
final class Clients {

    enum Verdict { ALLOWED, AUTHENTICATION_REFUSED, AUTHORIZATION_REFUSED, UNKNOWN }

    record Attempt(Verdict verdict, int records, int matches, String detail) {
        boolean refused() {
            return verdict == Verdict.AUTHENTICATION_REFUSED || verdict == Verdict.AUTHORIZATION_REFUSED;
        }
    }

    private static final Duration WAIT = Duration.ofSeconds(10);
    private static final int MAX_RECORDS = 10_000;

    private final Map<String, String> common;

    Clients(Map<String, String> common) {
        this.common = common == null ? Map.of() : common;
    }

    private Properties properties(Config.Client client) {
        Properties p = new Properties();
        p.put("bootstrap.servers", client.bootstrap());
        p.put("request.timeout.ms", "5000");
        p.put("default.api.timeout.ms", "10000");
        String protocol = client.properties().getOrDefault("security.protocol", "PLAINTEXT");
        if (protocol.endsWith("SSL")) {
            p.putAll(common);
        }
        p.putAll(client.properties());
        if (client.oauth() != null) {
            String token = client.oauth().token() != null ? client.oauth().token()
                    : TokenHandler.fetch(client.oauth(), common);
            p.put("sasl.login.callback.handler.class", TokenHandler.class.getName());
            p.put("sasl.jaas.config", TokenHandler.jaas(token));
        }
        return p;
    }

    Admin admin(Config.Client client) {
        return Admin.create(properties(client));
    }

    Attempt connect(Config.Client client) {
        try (Admin admin = admin(client)) {
            admin.describeCluster().nodes().get(WAIT.toMillis(), TimeUnit.MILLISECONDS);
            return new Attempt(Verdict.ALLOWED, 0, 0, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failure(e);
        } catch (ExecutionException | TimeoutException | RuntimeException e) {
            return failure(e);
        }
    }

    Attempt write(Config.Client client, String topic, String value) {
        try (var producer = producer(client)) {
            producer.send(new ProducerRecord<>(topic, value)).get(15, TimeUnit.SECONDS);
            return new Attempt(Verdict.ALLOWED, 1, 0, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failure(e);
        } catch (ExecutionException | TimeoutException | RuntimeException e) {
            return failure(e);
        }
    }

    private KafkaProducer<String, String> producer(Config.Client client) {
        Properties p = properties(client);
        p.put("enable.idempotence", "false");
        p.put("acks", "all");
        p.put("max.block.ms", "10000");
        p.put("delivery.timeout.ms", "10000");
        p.put("linger.ms", "0");
        return new KafkaProducer<>(p, new StringSerializer(), new StringSerializer());
    }

    private KafkaConsumer<String, String> consumer(Config.Client client) {
        Properties p = properties(client);
        p.put("enable.auto.commit", "false");
        p.put("auto.offset.reset", "earliest");
        p.put("allow.auto.create.topics", "false");
        return new KafkaConsumer<>(p, new StringDeserializer(), new StringDeserializer());
    }

    /**
     * group を使わずに先頭から読み、件数と、marker を含む件数だけを返す。値は持ち出さない。
     * 空でないはずのトピックから1件も読めず、エラーもない場合は判定できない。
     */
    Attempt read(Config.Client client, String topic, String marker) {
        try (var consumer = consumer(client)) {
            List<TopicPartition> partitions = new ArrayList<>();
            var infos = consumer.partitionsFor(topic, WAIT);
            if (infos == null || infos.isEmpty()) {
                return new Attempt(Verdict.UNKNOWN, 0, 0, "トピックが見つかりません: " + topic);
            }
            infos.forEach(i -> partitions.add(new TopicPartition(topic, i.partition())));
            consumer.assign(partitions);
            consumer.seekToBeginning(partitions);
            var end = consumer.endOffsets(partitions, WAIT);
            long deadline = System.nanoTime() + WAIT.toNanos();
            int records = 0;
            int matches = 0;
            while (System.nanoTime() < deadline && records < MAX_RECORDS) {
                for (ConsumerRecord<String, String> r : consumer.poll(Duration.ofMillis(500))) {
                    records++;
                    if (marker != null && r.value() != null && r.value().contains(marker)) {
                        matches++;
                    }
                }
                if (partitions.stream().allMatch(t -> consumer.position(t, WAIT) >= end.get(t))) {
                    break;
                }
            }
            boolean empty = end.values().stream().allMatch(o -> o == 0);
            if (records == 0 && !empty) {
                return new Attempt(Verdict.UNKNOWN, 0, 0, "時間内に読めませんでした: " + topic);
            }
            return new Attempt(Verdict.ALLOWED, records, matches, null);
        } catch (RuntimeException e) {
            return failure(e);
        }
    }

    Attempt describe(Config.Client client, String topic) {
        return call(client, admin -> admin.describeTopics(List.of(topic)).allTopicNames());
    }

    Attempt acls(Config.Client client) {
        return call(client, admin -> admin.describeAcls(AclBindingFilter.ANY).values());
    }

    private Attempt call(Config.Client client, Function<Admin, KafkaFuture<?>> request) {
        try (Admin admin = admin(client)) {
            request.apply(admin).get(WAIT.toMillis(), TimeUnit.MILLISECONDS);
            return new Attempt(Verdict.ALLOWED, 0, 0, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failure(e);
        } catch (ExecutionException | TimeoutException | RuntimeException e) {
            return failure(e);
        }
    }

    /** 何も購読しない形でグループに参加する。メッセージは読まない。 */
    Attempt join(Config.Client client) {
        Properties p = properties(client);
        p.put("group.id", "yata-probe-" + UUID.randomUUID());
        p.put("enable.auto.commit", "false");
        p.put("allow.auto.create.topics", "false");
        try (var consumer = new KafkaConsumer<>(p, new StringDeserializer(), new StringDeserializer())) {
            consumer.subscribe(Pattern.compile("yata-no-such-topic"));
            long deadline = System.nanoTime() + WAIT.toNanos();
            while (System.nanoTime() < deadline) {
                consumer.poll(Duration.ofMillis(500));
                if (consumer.groupMetadata().generationId() > 0) {
                    return new Attempt(Verdict.ALLOWED, 0, 0, null);
                }
            }
            return new Attempt(Verdict.UNKNOWN, 0, 0, "時間内にグループに参加できませんでした");
        } catch (RuntimeException e) {
            return failure(e);
        }
    }

    /** 作れるかの確認だけ (validateOnly)。トピックは作られない。 */
    Attempt tryCreate(Config.Client client) {
        try (Admin admin = admin(client)) {
            admin.createTopics(List.of(new NewTopic("yata-probe-" + UUID.randomUUID(), 1, (short) 1)),
                    new CreateTopicsOptions().validateOnly(true)).all().get(WAIT.toMillis(), TimeUnit.MILLISECONDS);
            return new Attempt(Verdict.ALLOWED, 0, 0, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failure(e);
        } catch (ExecutionException | TimeoutException | RuntimeException e) {
            return failure(e);
        }
    }

    /** 変えられるかの確認だけ (validateOnly)。設定は変わらない。 */
    Attempt tryAlter(Config.Client client, String topic) {
        try (Admin admin = admin(client)) {
            admin.incrementalAlterConfigs(Map.of(new ConfigResource(ConfigResource.Type.TOPIC, topic),
                    List.of(new AlterConfigOp(new ConfigEntry("retention.ms", "604800000"), AlterConfigOp.OpType.SET))),
                    new AlterConfigsOptions().validateOnly(true)).all().get(WAIT.toMillis(), TimeUnit.MILLISECONDS);
            return new Attempt(Verdict.ALLOWED, 0, 0, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failure(e);
        } catch (ExecutionException | TimeoutException | RuntimeException e) {
            return failure(e);
        }
    }

    static Attempt failure(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (t instanceof AuthenticationException) {
                return new Attempt(Verdict.AUTHENTICATION_REFUSED, 0, 0, t.getClass().getSimpleName());
            }
            if (t instanceof AuthorizationException) {
                return new Attempt(Verdict.AUTHORIZATION_REFUSED, 0, 0, t.getClass().getSimpleName());
            }
        }
        Throwable cause = error.getCause() == null ? error : error.getCause();
        return new Attempt(Verdict.UNKNOWN, 0, 0, cause.getClass().getSimpleName());
    }
}
