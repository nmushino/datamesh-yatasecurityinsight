package io.quarkusdroneshop.yata.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.quarkusdroneshop.yata.domain.permission.AclImpact;
import io.quarkusdroneshop.yata.domain.permission.AclImpact.Acl;
import io.quarkusdroneshop.yata.domain.permission.AclImpact.Effect;
import java.util.List;
import org.junit.jupiter.api.Test;

class AclImpactTest {

    @Test
    void 前方一致の追加で増える組を出し_拒否が優先する() {
        var topics = List.of("orders", "orders-pii", "other");
        var deny = new Acl("User:a", "DENY", "READ", "orders-pii", "LITERAL");
        var effects = AclImpact.effects(topics, List.of(deny), AclImpact.parse("+ allow User:a read orders*"));
        assertEquals(List.of(new Effect(true, "User:a", "orders", "READ")), effects);
    }
}
