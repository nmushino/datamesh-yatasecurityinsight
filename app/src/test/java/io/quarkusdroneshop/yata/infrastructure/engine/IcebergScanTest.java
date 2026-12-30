package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.sun.net.httpserver.HttpServer;
import io.quarkusdroneshop.yata.domain.verdict.Inputs;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class IcebergScanTest {

    private final List<String> methods = new ArrayList<>();
    private HttpServer server;
    private String base;

    /** 認証なしでも読め、表と一緒に資格情報を配る。 */
    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", e -> {
            methods.add(e.getRequestMethod());
            String path = e.getRequestURI().getPath();
            String body = path.equals("/v1/namespaces/s") ? "{\"properties\":{\"yata-scan-allowed\":\"owner\"}}"
                    : "{\"config\":{\"s3.secret-access-key\":\"very-secret\"}}";
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            e.sendResponseHeaders(200, bytes.length);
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

    private IcebergScan.Config config() {
        return new IcebergScan.Config(base, "", "s", List.of(new IcebergScan.Role("一般", "YATA_SECRET_T")),
                List.of(new IcebergScan.Table("s.customers", true, List.of())));
    }

    @Test
    void findsReachableTableAndCredentialsWithoutKeepingThem() throws Exception {
        var result = IcebergScan.run(config(), "owner", Map.of("YATA_SECRET_T", "token-value")::get, "local");
        Inputs.validated(List.of(result));
        assertEquals(List.of("ICEBERG-AUTH-BAD", "ICEBERG-AUTH-NONE", "ICEBERG-CREDENTIALS", "ICEBERG-PII-REACH",
                "ICEBERG-TLS"), result.findings().stream().map(f -> f.checkId()).sorted().toList());
        assertFalse(result.toString().contains("very-secret"));
        assertFalse(result.toString().contains("token-value"));
        assertEquals(List.of("GET"), methods.stream().distinct().toList());
    }

    @Test
    void wrongOwnerIsAnError() throws Exception {
        var result = IcebergScan.run(config(), "someone-else", k -> "t", "local");
        assertEquals(6, result.checks().stream().filter(c -> c.status() == Status.ERROR).count());
        assertEquals(1, methods.size());
    }

    @Test
    void postgresSettingsRefuseUnsafeNamesAndUnrelatedVariables() {
        var role = new PostgresScan.Role("a", "YATA_SECRET_U", "YATA_SECRET_P");
        assertThrows(IllegalArgumentException.class, () -> PostgresScan.validate(new PostgresScan.Config("db", 5432,
                "shop", null, List.of(role), List.of(new PostgresScan.Table("public.a;drop", false, List.of(), List.of())))));
        assertThrows(IllegalArgumentException.class, () -> PostgresScan.validate(new PostgresScan.Config("db", 5432,
                "shop", null, List.of(new PostgresScan.Role("a", "HOME", "YATA_SECRET_P")), List.of())));
        assertThrows(IllegalArgumentException.class, () -> PostgresScan.validate(new PostgresScan.Config(
                "db?x=1", 5432, "shop", null, List.of(role), List.of())));
    }
}
