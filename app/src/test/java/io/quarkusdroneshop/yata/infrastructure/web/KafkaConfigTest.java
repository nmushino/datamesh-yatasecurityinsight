package io.quarkusdroneshop.yata.infrastructure.web;

import static org.junit.jupiter.api.Assertions.assertThrows;

import io.quarkusdroneshop.yata.infrastructure.data.Db;
import jakarta.ws.rs.BadRequestException;
import org.junit.jupiter.api.Test;

class KafkaConfigTest {

    @Test
    void acceptsReferencesOnly() throws Exception {
        KafkaConfigApi.check("", Db.JSON.readTree("""
                {"properties":{"ssl.keystore.password":"${env:YATA_SECRET_A}","ssl.keystore.location":"${dir}/c/a.p12"}}"""));
        for (String bad : new String[] {"{\"properties\":{\"ssl.keystore.password\":\"plain\"}}",
                "{\"properties\":{\"sasl.login.callback.handler.class\":\"x\"}}",
                "{\"properties\":{\"ssl.keystore.location\":\"/etc/passwd\"}}"}) {
            var node = Db.JSON.readTree(bad);
            assertThrows(BadRequestException.class, () -> KafkaConfigApi.check("", node));
        }
    }
}
