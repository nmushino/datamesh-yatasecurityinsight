package io.quarkusdroneshop.yata.infrastructure;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.data.SiteSecrets;
import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;

class SiteSecretsTest {

    @Test
    void findsEveryNameAtAnyDepth() throws IOException {
        var config = Db.JSON.readTree("{\"web\":{\"login\":{\"passwordEnv\":\"YATA_SECRET_B\"}},"
                + "\"mcp\":{\"roles\":[{\"tokenEnv\":\"YATA_SECRET_A\"}],\"x\":\"plain\"}}");
        assertEquals(List.of("YATA_SECRET_A", "YATA_SECRET_B"), List.copyOf(SiteSecrets.names(config)));
    }
}
