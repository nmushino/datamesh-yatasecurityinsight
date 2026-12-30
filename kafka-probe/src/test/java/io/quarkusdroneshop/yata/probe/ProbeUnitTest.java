package io.quarkusdroneshop.yata.probe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.quarkusdroneshop.yata.model.CheckResult;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ProbeUnitTest {

    private static Status status(Results r, String id) {
        return r.checks().stream().filter(c -> c.id().equals(id)).findFirst().orElseThrow().status();
    }

    @Test
    void nothingRunIsNotPassed() {
        Results r = new Results();
        assertEquals(Results.CHECK_IDS.size(), r.checks().size());
        assertEquals(Status.NOT_RUN, status(r, "KAFKA-TLS"));
    }

    @Test
    void partlyUntestedIsNotPassed() {
        Results r = new Results();
        r.pass("KAFKA-AUTH-REVOKED");
        r.notRun("KAFKA-AUTH-REVOKED", "oauth");
        assertEquals(Status.NOT_RUN, status(r, "KAFKA-AUTH-REVOKED"));
    }

    @Test
    void controlFailureCancelsPassButKeepsFailure() {
        Results r = new Results();
        r.pass("KAFKA-AUTHZ-READ");
        r.fail("KAFKA-TLS", "HIGH", "kafka://x", "open", Map.of());
        r.controlFailed("unreachable");
        assertEquals(Status.ERROR, status(r, "KAFKA-AUTHZ-READ"));
        assertEquals(Status.FAILED, status(r, "KAFKA-TLS"));
    }

    @Test
    void sameFindingIsReportedOnce() {
        Results r = new Results();
        r.fail("KAFKA-TLS", "HIGH", "kafka://x", "open", Map.of());
        r.fail("KAFKA-TLS", "HIGH", "kafka://x", "open", Map.of());
        assertEquals(1, r.findings().size());
    }

    @Test
    void exitCodes() {
        assertEquals(0, Main.exitCode(List.of(new CheckResult("a", Status.PASSED, null))));
        assertEquals(2, Main.exitCode(List.of(new CheckResult("a", Status.NOT_RUN, null))));
        assertEquals(1, Main.exitCode(List.of(new CheckResult("a", Status.ERROR, null),
                new CheckResult("b", Status.FAILED, null))));
    }

    /** 1回だけ接続を受け、要求を読んでから handler に渡す。 */
    private static Wire.Reply against(Consumer<Socket> handler) throws IOException {
        try (ServerSocket server = new ServerSocket(0)) {
            Thread thread = Thread.ofVirtual().start(() -> {
                try (Socket s = server.accept()) {
                    int size = ByteBuffer.wrap(s.getInputStream().readNBytes(4)).getInt();
                    s.getInputStream().readNBytes(size);
                    handler.accept(s);
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
            Wire.Reply reply = Wire.plaintext("localhost:" + server.getLocalPort(), Wire.API_VERSIONS);
            thread.interrupt();
            return reply;
        }
    }

    @Test
    void answeredRefusedAndClosedAreDistinguished() throws IOException {
        assertEquals(Wire.Reply.ANSWERED, against(s -> {
            try {
                s.getOutputStream().write(ByteBuffer.allocate(8).putInt(4).putInt(0x59415441).array());
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }));
        assertEquals(Wire.Reply.REFUSED, against(s -> {}));
        int port;
        try (ServerSocket server = new ServerSocket(0)) {
            port = server.getLocalPort();
        }
        assertEquals(Wire.Reply.CLOSED, Wire.plaintext("localhost:" + port, Wire.API_VERSIONS));
    }

    /** 認証情報の拒否だけを「拒否」とし、認可サーバーの故障は判定できないとする。 */
    @Test
    void identityProviderRefusalIsNotAnOutage() throws IOException {
        var server = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("localhost", 0), 0);
        for (var entry : Map.of("/ok", "200 {\"access_token\":\"a.b.c\"}",
                "/refused", "401 {\"error\":\"invalid_client\"}", "/broken", "503 {}").entrySet()) {
            String[] reply = entry.getValue().split(" ", 2);
            server.createContext(entry.getKey(), exchange -> {
                byte[] body = reply[1].getBytes();
                exchange.sendResponseHeaders(Integer.parseInt(reply[0]), body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
        }
        server.start();
        try {
            String base = "http://localhost:" + server.getAddress().getPort();
            java.util.function.Function<String, Config.Oauth> at =
                    path -> new Config.Oauth(base + path, "id", "secret", null);
            assertEquals("a.b.c", TokenHandler.fetch(at.apply("/ok"), Map.of()));
            assertThrows(org.apache.kafka.common.errors.AuthenticationException.class,
                    () -> TokenHandler.fetch(at.apply("/refused"), Map.of()));
            assertThrows(IllegalStateException.class, () -> TokenHandler.fetch(at.apply("/broken"), Map.of()));
        } finally {
            server.stop(0);
        }
        assertThrows(IllegalArgumentException.class, () -> TokenHandler.jaas("a\" x=\"y"));
    }

    @Test
    void configReadsSecretsFromEnvironment(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("c.json");
        String client = "{\"principal\":\"p\",\"bootstrap\":\"b:1\",\"properties\":{\"k\":\"${env:SECRET}\"}}";
        Files.writeString(file, "{\"mode\":\"local\",\"listeners\":[\"b:1\"],\"topics\":[\"t\"],\"admin\":" + client
                + ",\"methods\":[{\"name\":\"m\",\"type\":\"scram\",\"allowed\":" + client + ",\"denied\":" + client
                + ",\"invalid\":" + client + "}]}");
        Config config = Config.load(file, name -> "a\"b\\c");
        assertEquals("a\"b\\c", config.admin().properties().get("k"));
        assertThrows(IllegalArgumentException.class, () -> Config.load(file, name -> null));
    }
}
