package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpServer;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class BolaTest {

    /** checksOwner が false なら、誰の注文でも返す。 */
    private static Status probe(boolean checksOwner) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/orders/", x -> {
            String user = x.getRequestHeaders().getFirst("Authorization").replace("Bearer ", "");
            boolean own = x.getRequestURI().getPath().endsWith("/" + (user.equals("alice") ? "1" : "2"));
            x.sendResponseHeaders(!checksOwner || own ? 200 : 403, -1);
            x.close();
        });
        server.start();
        try {
            var plan = new ApiProbe.Plan(null,
                    List.of(new ApiProbe.Role("a", null, null, "YATA_SECRET_A"),
                            new ApiProbe.Role("b", null, null, "YATA_SECRET_B")),
                    List.of(), null, null, null, new ApiProbe.Bola("/orders/{id}", Map.of("a", "1", "b", "2")));
            ApiProbe.validate(plan);
            var extras = new ApiExtras();
            extras.run(URI.create("http://127.0.0.1:" + server.getAddress().getPort()), plan,
                    Map.of("YATA_SECRET_A", "alice", "YATA_SECRET_B", "bob")::get);
            return extras.checks.get(0).status();
        } finally {
            server.stop(0);
        }
    }

    @Test
    void 相手のデータを読めれば不合格() throws IOException, Exception {
        assertEquals(Status.FAILED, probe(false));
        assertEquals(Status.PASSED, probe(true));
    }
}
