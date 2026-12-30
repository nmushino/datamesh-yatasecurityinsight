package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.quarkusdroneshop.yata.infrastructure.engine.AuthzProbe.Page;
import io.quarkusdroneshop.yata.infrastructure.engine.AuthzProbe.Plan;
import io.quarkusdroneshop.yata.infrastructure.engine.AuthzProbe.Role;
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

class AuthzProbeTest {

    private final List<String> requests = new ArrayList<>();
    private HttpServer server;
    private String base;

    /** /mine はログインした人、/admin は boss だけ、/broken は失敗する。パスワードは pw。 */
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
        String cookie = String.valueOf(e.getRequestHeaders().getFirst("Cookie"));
        boolean signedIn = cookie.contains("user=");
        int code = 200;
        String body = "page";
        if (path.equals("/.well-known/yata-scan-allowed")) {
            body = "owner-token\n";
        } else if (path.equals("/login") && e.getRequestMethod().equals("GET")) {
            body = "<form method=\"post\" action=\"/login\"><input type=\"hidden\" name=\"state\" value=\"s1\"></form>";
        } else if (path.equals("/login")) {
            String sent = new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            boolean ok = sent.contains("state=s1") && sent.contains("password=pw");
            if (ok) {
                e.getResponseHeaders().add("Set-Cookie",
                        "user=" + (sent.contains("username=boss") ? "boss" : "staff") + "; Path=/");
            }
            code = ok ? 302 : 401;
        } else if (path.equals("/mine")) {
            code = signedIn ? 200 : 302;
        } else if (path.equals("/admin")) {
            code = cookie.contains("user=boss") ? 200 : 403;
        } else if (path.equals("/broken")) {
            code = 500;
        }
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        e.sendResponseHeaders(code, bytes.length);
        e.getResponseBody().write(bytes);
        e.close();
    }

    private static final Map<String, String> ENV = Map.of("YATA_SECRET_STAFF", "staff", "YATA_SECRET_BOSS", "boss",
            "YATA_SECRET_PW", "pw", "YATA_SECRET_WRONG", "no");

    private static Plan plan(String... pages) {
        return new Plan("/login", List.of(new Role("一般", "YATA_SECRET_STAFF", "YATA_SECRET_PW"),
                new Role("管理者", "YATA_SECRET_BOSS", "YATA_SECRET_PW"),
                new Role("失敗", "YATA_SECRET_STAFF", "YATA_SECRET_WRONG")),
                List.of(pages).stream().map(p -> new Page(p, List.of())).toList());
    }

    @Test
    void reportsWhoCanSeeEachPageUsingOnlyGetAfterSignIn() throws Exception {
        var cells = AuthzProbe.run(base, "owner-token", plan("/mine", "/admin", "/broken"), ENV::get);
        assertEquals(Map.of("未ログイン", "hidden", "一般", "seen", "管理者", "seen", "失敗", "error"), at(cells, "/mine"));
        assertEquals(Map.of("未ログイン", "hidden", "一般", "hidden", "管理者", "seen", "失敗", "error"), at(cells, "/admin"));
        assertEquals("error", at(cells, "/broken").get("管理者"));
        assertEquals(List.of("POST /login", "POST /login", "POST /login"),
                requests.stream().filter(r -> !r.startsWith("GET ")).toList());
    }

    private static Map<String, String> at(List<AuthzProbe.Cell> cells, String path) {
        return cells.stream().filter(c -> c.path().equals(path))
                .collect(Collectors.toMap(AuthzProbe.Cell::role, AuthzProbe.Cell::status));
    }

    @Test
    void stopsBeforeSigningInWhenOwnershipIsNotConfirmed() {
        assertThrows(IllegalArgumentException.class,
                () -> AuthzProbe.run(base, "other-token", plan("/mine"), ENV::get));
        assertEquals(List.of("GET /.well-known/yata-scan-allowed"), requests);
    }

    @Test
    void refusesLogoutOtherSitesAndUnrelatedEnvironmentVariables() {
        for (String path : List.of("/logout", "/Log-Out", "//example.com/", "http://example.com/")) {
            assertThrows(IllegalArgumentException.class, () -> AuthzProbe.validate(plan(path)), path);
        }
        assertThrows(IllegalArgumentException.class, () -> AuthzProbe.validate(
                new Plan("/login", List.of(new Role("x", "HOME", "YATA_SECRET_PW")), List.of())));
    }
}
