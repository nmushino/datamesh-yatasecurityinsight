package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.quarkusdroneshop.yata.infrastructure.engine.ApiProbe.Endpoint;
import io.quarkusdroneshop.yata.infrastructure.engine.ApiProbe.Plan;
import io.quarkusdroneshop.yata.infrastructure.engine.ApiProbe.Role;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ApiProbeTest {

    private final List<String> requests = new ArrayList<>();
    private HttpServer server;
    private String base;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private void handle(HttpExchange e) throws IOException {
        String path = e.getRequestURI().getPath();
        requests.add(e.getRequestMethod() + " " + path);
        boolean signedIn = "Bearer t1".equals(e.getRequestHeaders().getFirst("Authorization"));
        int code = 200;
        String body = "{}";
        var headers = e.getResponseHeaders();
        if (path.equals("/.well-known/yata-scan-allowed")) {
            body = "owner-token";
        } else if (path.equals("/safe")) {
            code = signedIn ? 200 : 401;
            headers.add("X-Content-Type-Options", "nosniff");
            headers.add("Cache-Control", "no-store");
            body = "{\"id\":\"1234567890123456\"}";
        } else if (path.equals("/weak")) {
            headers.add("Access-Control-Allow-Origin", e.getRequestHeaders().getFirst("Origin"));
            body = "{\"card\":\"4111 1111 1111 1111\"}";
        } else if (path.equals("/fail")) {
            code = 500;
            body = "Traceback (most recent call last)";
        }
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        e.sendResponseHeaders(code, bytes.length);
        e.getResponseBody().write(bytes);
        e.close();
    }

    private static Plan plan(String... paths) {
        return new Plan(null, List.of(new Role("一般", null, null, "YATA_SECRET_TOKEN")),
                List.of(paths).stream().map(p -> new Endpoint(p, List.of("一般"))).toList());
    }

    @Test
    void reportsWhoCanCallAndTheKindsOfWeaknessWithoutValues() throws Exception {
        var result = ApiProbe.run(base, "owner-token", plan("/safe", "/weak", "/fail"),
                Map.of("YATA_SECRET_TOKEN", "t1")::get);
        var cells = result.cells().stream()
                .collect(Collectors.toMap(c -> c.path() + " " + c.role(), ApiProbe.Cell::status));
        assertEquals("hidden", cells.get("/safe 未ログイン"));
        assertEquals("seen", cells.get("/safe 一般"));
        assertEquals("error", cells.get("/fail 一般"));
        var kinds = result.issues().stream().map(i -> i.path() + " " + i.kind()).sorted().toList();
        assertEquals(List.of("/fail error", "/weak cache", "/weak cors", "/weak nosniff", "/weak pii"), kinds);
        assertFalse(result.toString().contains("4111"));
        assertFalse(result.toString().contains("t1,"));
        assertEquals(List.of(), requests.stream().filter(r -> !r.startsWith("GET ")).toList());
    }

    @Test
    void callsNothingElseWhenOwnershipIsNotConfirmed() {
        assertThrows(IllegalArgumentException.class,
                () -> ApiProbe.run(base, "other", plan("/safe"), Map.of("YATA_SECRET_TOKEN", "t1")::get));
        assertEquals(List.of("GET /.well-known/yata-scan-allowed"), requests);
    }

    @Test
    void refusesOtherSitesPlaceholdersAndUnrelatedEnvironmentVariables() {
        for (String path : List.of("//example.com/", "http://example.com/", "/orders/{id}", "/logout")) {
            assertThrows(IllegalArgumentException.class, () -> ApiProbe.validate(plan(path)), path);
        }
        assertThrows(IllegalArgumentException.class, () -> ApiProbe.validate(
                new Plan(null, List.of(new Role("x", null, null, "HOME")), List.of())));
    }
}
