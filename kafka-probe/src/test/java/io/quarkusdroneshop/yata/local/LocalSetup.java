package io.quarkusdroneshop.yata.local;

import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.admin.ScramCredentialInfo;
import org.apache.kafka.clients.admin.ScramMechanism;
import org.apache.kafka.clients.admin.UserScramCredentialUpsertion;
import org.apache.kafka.common.acl.AccessControlEntry;
import org.apache.kafka.common.acl.AclBinding;
import org.apache.kafka.common.acl.AclOperation;
import org.apache.kafka.common.acl.AclPermissionType;
import org.apache.kafka.common.quota.ClientQuotaAlteration;
import org.apache.kafka.common.quota.ClientQuotaEntity;
import org.apache.kafka.common.resource.PatternType;
import org.apache.kafka.common.resource.ResourcePattern;
import org.apache.kafka.common.resource.ResourceType;

/**
 * 手元の Kafka に利用者、トピック、ACL を作る。試験用。
 * 引数: 証明書のフォルダー、構成 (clean、read-all、dlq)、パスワード。
 */
public final class LocalSetup {

    private LocalSetup() {}

    public static void main(String[] args) throws Exception {
        String dir = args[0];
        String variant = args[1];
        String password = args[2];
        Properties p = new Properties();
        p.put("bootstrap.servers", "localhost:19095");
        p.put("security.protocol", "SSL");
        p.put("ssl.truststore.location", dir + "/truststore.p12");
        p.put("ssl.truststore.password", password);
        p.put("ssl.keystore.location", dir + "/admin.p12");
        p.put("ssl.keystore.password", password);
        try (Admin admin = Admin.create(p)) {
            var scram = new ScramCredentialInfo(ScramMechanism.SCRAM_SHA_512, 4096);
            admin.alterUserScramCredentials(List.of("app-allowed", "app-denied", "general", "other-app").stream()
                    .<org.apache.kafka.clients.admin.UserScramCredentialAlteration>map(
                            u -> new UserScramCredentialUpsertion(u, scram, password))
                    .toList()).all().get(30, TimeUnit.SECONDS);
            admin.createTopics(List.of("yata.scan-allowed", "yata-orders", "yata-orders-dlq", "other-topic").stream()
                    .map(t -> new NewTopic(t, 1, (short) 1)).toList()).all().get(30, TimeUnit.SECONDS);

            List<AclBinding> acls = new ArrayList<>();
            // old-token は、認可サーバーで止めたが、Kafka の権限を消し忘れた状態
            if (variant.equals("old-token")) {
                for (String topic : List.of("yata-orders", "yata-orders-dlq")) {
                    for (AclOperation op : List.of(AclOperation.READ, AclOperation.WRITE, AclOperation.DESCRIBE)) {
                        acls.add(allow("User:service-account-app-revoked", topic, op));
                    }
                }
            }
            for (String user : List.of("User:app-allowed", "User:CN=app-allowed", "User:service-account-app-allowed")) {
                for (String topic : List.of("yata-orders", "yata-orders-dlq")) {
                    for (AclOperation op : List.of(AclOperation.READ, AclOperation.WRITE, AclOperation.DESCRIBE)) {
                        acls.add(allow(user, topic, op));
                    }
                }
            }
            acls.add(allow("User:other-app", "other-topic", AclOperation.READ));
            acls.add(allow("User:CN=other-app", "other-topic", AclOperation.READ));
            if (variant.equals("read-all")) {
                acls.add(allow("User:other-app", "*", AclOperation.READ));
                acls.add(allow("User:CN=other-app", "*", AclOperation.READ));
            }
            if (variant.equals("dlq")) {
                acls.add(allow("User:general", "yata-orders-dlq", AclOperation.READ));
                acls.add(allow("User:CN=general", "yata-orders-dlq", AclOperation.READ));
            }
            // admin-open は、許可のないはずの利用者に、グループ、トピックの作成、設定の変更を許した状態
            if (variant.equals("admin-open")) {
                for (String user : List.of("User:app-denied", "User:CN=app-denied")) {
                    acls.add(allow(user, ResourceType.GROUP, "*", AclOperation.READ));
                    acls.add(allow(user, ResourceType.CLUSTER, "kafka-cluster", AclOperation.CREATE));
                    acls.add(allow(user, ResourceType.TOPIC, "yata-orders", AclOperation.ALTER_CONFIGS));
                }
            }
            // weak-config は、アプリの利用者にクラスタの参照を許し、流量の上限を設定しない状態
            if (variant.equals("weak-config")) {
                for (String user : List.of("User:app-allowed", "User:CN=app-allowed")) {
                    acls.add(allow(user, ResourceType.CLUSTER, "kafka-cluster", AclOperation.DESCRIBE));
                }
            } else {
                admin.alterClientQuotas(List.of(new ClientQuotaAlteration(
                        new ClientQuotaEntity(java.util.Collections.singletonMap(ClientQuotaEntity.USER, null)),
                        List.of(new ClientQuotaAlteration.Op("producer_byte_rate", 10_000_000.0))))).all()
                        .get(30, TimeUnit.SECONDS);
            }
            admin.createAcls(acls).all().get(30, TimeUnit.SECONDS);
        }
    }

    private static AclBinding allow(String principal, String topic, AclOperation operation) {
        return allow(principal, ResourceType.TOPIC, topic, operation);
    }

    private static AclBinding allow(String principal, ResourceType type, String name, AclOperation operation) {
        return new AclBinding(new ResourcePattern(type, name, PatternType.LITERAL),
                new AccessControlEntry(principal, "*", operation, AclPermissionType.ALLOW));
    }
}
