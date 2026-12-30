package io.quarkusdroneshop.yata.probe;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.common.acl.AclBindingFilter;
import org.apache.kafka.common.resource.ResourceType;

/** トピックの名前と、トピックの ACL を読むだけ。何も変えない。 */
final class AclDump {

    private AclDump() {}

    static String json(Config config) throws Exception {
        try (Admin admin = new Clients(config.truststore()).admin(config.admin())) {
            List<Map<String, String>> acls = new ArrayList<>();
            for (var acl : admin.describeAcls(AclBindingFilter.ANY).values().get(15, TimeUnit.SECONDS)) {
                if (acl.pattern().resourceType() == ResourceType.TOPIC) {
                    Map<String, String> row = new LinkedHashMap<>();
                    row.put("principal", acl.entry().principal());
                    row.put("permission", acl.entry().permissionType().name());
                    row.put("operation", acl.entry().operation().name());
                    row.put("name", acl.pattern().name());
                    row.put("pattern", acl.pattern().patternType().name());
                    acls.add(row);
                }
            }
            var topics = admin.listTopics().names().get(15, TimeUnit.SECONDS).stream().sorted().toList();
            return new ObjectMapper().writeValueAsString(Map.of("topics", topics, "acls", acls));
        }
    }
}
