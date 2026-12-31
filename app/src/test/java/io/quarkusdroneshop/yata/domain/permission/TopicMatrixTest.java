package io.quarkusdroneshop.yata.domain.permission;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TopicMatrixTest {

    @Test
    void findsExtraAndMissingPermissions() {
        var acls = List.of(new AclImpact.Acl("User:other", "ALLOW", "READ", "orders", "LITERAL"),
                new AclImpact.Acl("User:app", "ALLOW", "WRITE", "orders", "LITERAL"));
        var definition = new Definition(Map.of("shop", "User:app"),
                List.of(new Definition.Asset("orders", null, List.of("shop"), List.of("shop"))));
        var result = TopicMatrix.compare(List.of("orders", "payments", "__consumer_offsets"), acls, definition);
        assertEquals(List.of(new TopicMatrix.Gap("User:other", "orders", "READ", true),
                new TopicMatrix.Gap("User:app", "orders", "READ", false)), result.gaps());
        assertEquals(List.of("payments"), result.undefined());
    }
}
