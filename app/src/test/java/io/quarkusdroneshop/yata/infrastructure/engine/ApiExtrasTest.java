package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ApiExtrasTest {

    private HttpServer server;
    private String base;
    private boolean defended;
    private int logins;

    /** defended は、ログインの失敗を制限し、呼び出しを制限し、ログアウトでセッションを無効にする。 */
    @BeforeEach
    void start() throws IOException {
        boolean[] alive = {false};
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", e -> {
            String path = e.getRequestURI().getPath();
            boolean cookie = String.valueOf(e.getRequestHeaders().getFirst("Cookie")).contains("s=1");
            int code = 200;
            String body = "ok";
            if (path.equals("/login") && e.getRequestMethod().equals("GET")) {
                body = "<form action=\"/login\"></form>";
            } else if (path.equals("/login")) {
                boolean right = new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8).contains("password=pw");
                if (right) {
                    alive[0] = true;
                    e.getResponseHeaders().add("Set-Cookie", "s=1; Path=/");
                }
                code = right ? 302 : defended && ++logins > 5 ? 429 : 401;
            } else if (path.equals("/logout")) {
                alive[0] &= !defended;
            } else if (path.equals("/me")) {
                code = cookie && alive[0] ? 200 : 401;
            } else if (path.equals("/search")) {
                code = defended ? 429 : 200;
            }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            e.sendResponseHeaders(code, bytes.length);
            e.getResponseBody().write(bytes);
            e.close();
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private static final ApiProbe.Plan PLAN = new ApiProbe.Plan("/login",
            List.of(new ApiProbe.Role("一般", "YATA_SECRET_U", "YATA_SECRET_P", null)), List.of(),
            new ApiProbe.LoginLimit("YATA_SECRET_L", 8), new ApiProbe.RateLimit(null, "/search", 6),
            new ApiProbe.Logout("一般", "/logout", null, "/me"));
    private static final Map<String, String> ENV = Map.of("YATA_SECRET_U", "u", "YATA_SECRET_P", "pw",
            "YATA_SECRET_L", "nobody");

    private List<String> run() throws InterruptedException {
        ApiProbe.validate(PLAN);
        var extras = new ApiExtras();
        extras.tls(URI.create(base));
        extras.run(URI.create(base), PLAN, ENV::get);
        return extras.checks.stream().map(c -> c.id() + " " + c.status()).toList();
    }

    @Test
    void reportsMissingDefences() throws Exception {
        assertEquals(List.of("API-LOGIN-LIMIT FAILED", "API-RATE-LIMIT FAILED", "API-LOGOUT FAILED"), run());
    }

    @Test
    void passesWhenDefencesWork() throws Exception {
        defended = true;
        assertEquals(List.of("API-LOGIN-LIMIT PASSED", "API-RATE-LIMIT PASSED", "API-LOGOUT PASSED"), run());
    }

    @Test
    void keepsTheNumberOfAttemptsSmall() {
        assertThrows(IllegalArgumentException.class, () -> ApiProbe.validate(new ApiProbe.Plan("/login", List.of(),
                List.of(), new ApiProbe.LoginLimit("YATA_SECRET_L", 1000), null, null)));
    }
}
