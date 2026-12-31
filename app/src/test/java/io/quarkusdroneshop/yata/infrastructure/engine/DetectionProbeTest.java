package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class DetectionProbeTest {

    private final List<String> requests = new ArrayList<>();
    private final List<String> bodies = new ArrayList<>();
    private HttpServer server;
    private String base;
    private int failureStatus = 401;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            synchronized (requests) {
                requests.add(exchange.getRequestMethod() + " " + path);
            }
            int status = 200;
            String text = "ok";
            if (path.equals("/.well-known/yata-scan-allowed")) {
                text = "token-123";
            } else if (path.equals("/login") && exchange.getRequestMethod().equals("GET")) {
                text = "<form method=\"post\" action=\"/login\"></form>";
            } else if (path.equals("/login")) {
                bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                status = failureStatus;
            }
            byte[] out = text.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void opensOnlySafePagesUpToTheLimit() throws Exception {
        DetectionProbe.manyPages(base, "token-123", List.of("/a", "/logout", "//other.example/x", "/o/{id}"));
        assertEquals(101, requests.size());
        assertTrue(requests.stream().skip(1).allMatch("GET /a"::equals));
    }

    @Test
    void sendsNothingWithoutOwnership() {
        assertThrows(IllegalArgumentException.class, () -> DetectionProbe.manyPages(base, "other", List.of("/a")));
        assertEquals(List.of("GET /.well-known/yata-scan-allowed"), requests);
    }

    @Test
    void opensOnlyForbiddenPages() throws Exception {
        var plan = new AuthzProbe.Plan("/login", List.of(), List.of(new AuthzProbe.Page("/admin", List.of("管理者"))));
        DetectionProbe.forbiddenPages(base, "token-123", plan, name -> null);
        assertEquals(List.of("GET /.well-known/yata-scan-allowed", "GET /admin"), requests);
    }

    @Test
    void failsToSignInWithANameThatDoesNotExist() throws Exception {
        DetectionProbe.loginFailures(base, "token-123", "/login", null);
        assertEquals(10, bodies.size());
        assertTrue(bodies.stream().allMatch(b -> b.contains("username=yata-detection-test")));
    }

    @Test
    void stopsWhenTheSiteStartsLimiting() throws Exception {
        failureStatus = 429;
        DetectionProbe.loginFailures(base, "token-123", "/login", "tester");
        assertEquals(1, bodies.size());
    }
}
