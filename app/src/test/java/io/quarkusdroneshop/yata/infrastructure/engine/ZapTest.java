package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.domain.coverage.Screens;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;

class ZapTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Zap.Login LOGIN = new Zap.Login("http://app:1/login", "U", "P", "IN", "/a", "SID");
    private static final Zap.Config CONFIG = new Zap.Config("http://app:1", "token-123", LOGIN, "/a",
            List.of("/hidden"), List.of(new Screens.Exclusion("/logout", "ログアウトする", "admin")), 1);

    private static String entry(String path, int status, String body) {
        return "{\"request\":{\"method\":\"GET\",\"url\":\"http://app:1" + path + "\"},\"response\":{\"status\":"
                + status + ",\"headers\":[{\"name\":\"Location\",\"value\":\"/login\"}],\"content\":"
                + "{\"mimeType\":\"text/html\",\"text\":\"" + body + "\"}}}";
    }

    private String screens = "{\"screens\":[]}";

    private EngineResult parse(String... entries) throws IOException {
        var har = JSON.readTree("{\"log\":{\"entries\":[" + String.join(",", entries) + "]}}");
        var report = JSON.readTree("""
                {"@version":"2","site":[{"alerts":[{"pluginid":"10062","riskcode":"3","name":"PII",
                 "instances":[{"uri":"http://app:1/orders/7?q=SECRET","evidence":"SECRET"},
                              {"uri":"http://app:1/orders/8","evidence":"SECRET"}]},
                 {"pluginid":"10024","riskcode":"0","name":"info","instances":[{"uri":"http://app:1/a"}]}]}]}""");
        var opened = JSON.readTree(screens);
        return Zap.parse(CONFIG, report, har, opened, "app", "local", "2026-12-30T00:00:00Z", null);
    }

    @Test
    void countsScreensAndKeepsNoValues() throws IOException {
        EngineResult r = parse(entry("/a", 200, "IN <a href='/orders/1'>1</a> <a href='/b'>b</a> "
                        + "<a href='/logout'>x</a> <a href='http://other/c'>c</a>"),
                entry("/orders/1", 200, "IN"), entry("/c", 302, ""), entry("/static", 0, ""),
                entry("/callback?state=s&code=c", 401, ""));
        // /a と /orders/{id} を調べた。/b はリンクだけ、/c はログインへ戻された、/hidden は登録だけ
        assertEquals(2, r.coverage().examined());
        assertEquals(List.of("/b", "/c", "/hidden"), r.coverage().missed());
        assertEquals(5, r.coverage().total());
        assertEquals(1, r.findings().size());
        assertEquals("web:///orders/{id}", r.findings().get(0).location());
        assertTrue(!JSON.writeValueAsString(r).contains("SECRET"));
    }

    /** # の画面を数えないと、1画面だけで 100% になる。 */
    @Test
    void hashScreensAreNotCountedAsExamined() throws IOException {
        EngineResult r = parse(entry("/", 200, "IN <a href='#'>top</a> <a href='#domains'>d</a>"),
                entry("/robots.txt", 302, ""));
        assertEquals(1, r.coverage().examined());
        assertEquals(List.of("/#domains", "/hidden"), r.coverage().missed());
        assertEquals(3, r.coverage().total());
    }

    @Test
    void hashScreenCountsOnlyWhenTheBrowserShowedIt() throws IOException {
        screens = "{\"screens\":[{\"path\":\"/#domains\",\"shown\":true},{\"path\":\"/#ghost\",\"shown\":false}]}";
        EngineResult r = parse(entry("/", 200, "IN <a href='#domains'>d</a><a href='#ghost'>g</a>"));
        assertEquals(2, r.coverage().examined());
        assertEquals(List.of("/#ghost", "/hidden"), r.coverage().missed());
    }

    /** 転送をたどった Keycloak の画面が、対象のアドレスで記録されても、対象の指摘にしない。 */
    @Test
    void loginPageOfAnotherSiteIsNotTheApp() throws IOException {
        EngineResult r = parse(entry("/", 200, "IN"), entry("/orders/7", 200,
                "<form action='http://idp:2/auth?code=SECRET'><input type='password'></form><a href='/kc'>x</a>"),
                entry("/orders/8", 200, "<form action='http://idp:2/auth'><input type='password'></form>"));
        assertEquals(List.of(), r.findings());
        assertFalse(r.coverage().missed().contains("/kc"));
    }

    /** ログインの画面から認可サーバーへ送るだけの入口は、数えない。保護された画面の直接の転送は数える。 */
    @Test
    void entranceToTheAuthorizationServerIsNotAScreen() throws IOException {
        String redirect = "{\"request\":{\"method\":\"GET\",\"url\":\"http://app:1%s\"},\"response\":{\"status\":302,"
                + "\"headers\":[{\"name\":\"Location\",\"value\":\"%s\"}],\"content\":{}}}";
        String idp = "http://idp:2/auth?response_type=code";
        EngineResult r = parse(redirect.formatted("/login", "/sso"), redirect.formatted("/sso", idp),
                redirect.formatted("/secret", idp), entry("/a", 200, "IN <a href='/sso'>in</a>"));
        assertEquals(List.of("/hidden", "/secret"), r.coverage().missed());
        assertEquals(3, r.coverage().total());
    }

    /** ユーザー名を先に入れる形は、ログインの転送先へ送るフォームで見分ける。ログアウトのフォームがある画面は残す。 */
    @Test
    void usernameFirstLoginOfTheIdpIsNotTheApp() throws IOException {
        String redirect = "{\"request\":{\"method\":\"GET\",\"url\":\"http://app:1/login\"},\"response\":{\"status\":302,"
                + "\"headers\":[{\"name\":\"Location\",\"value\":\"http://idp:2/auth?response_type=code\"}],\"content\":{}}}";
        EngineResult r = parse(redirect, entry("/a", 200, "IN <form action='http://idp:2/logout'><button>out</button></form>"),
                entry("/orders/7", 200, "<form action='http://idp:2/login'><input name='username'></form><a href='/kc'>x</a>"));
        assertFalse(r.coverage().missed().contains("/kc"));
        assertTrue(r.scope().contains("screen:/a"));
        assertFalse(r.scope().stream().anyMatch(v -> v.startsWith("screen:/orders")));
    }

    @Test
    void notLoggedInIsError() throws IOException {
        EngineResult r = parse(entry("/a", 200, "ログインしてください"));
        assertTrue(r.checks().stream().allMatch(c -> c.status() == Status.ERROR));
    }

    @Test
    void refusesUnsafeConfig() {
        Zap zap = new Zap("podman", "image", null, "local", name -> "x");
        zap.validate(CONFIG);
        assertThrows(IllegalArgumentException.class, () -> zap.validate(new Zap.Config("file:///etc", "token-123",
                null, null, null, null, null)));
        assertThrows(IllegalArgumentException.class, () -> zap.validate(new Zap.Config("http://app", "token-123",
                null, null, null, List.of(new Screens.Exclusion("/x", "", "admin")), null)));
    }

    @Test
    void personalDataBehindLoginIsNotAFinding() throws IOException {
        var har = JSON.readTree("{\"log\":{\"entries\":[" + entry("/a", 200, "IN") + "," + entry("/orders/7", 200, "IN") + "]}}");
        var report = JSON.readTree("""
                {"site":[{"alerts":[{"pluginid":"10062","riskcode":"3","name":"PII",
                 "instances":[{"uri":"http://app:1/orders/7","evidence":"SECRET"}]}]}]}""");
        var opened = JSON.readTree(screens);
        assertEquals(0, Zap.parse(CONFIG, report, har, opened, "app", "local", "2026-12-30T00:00:00Z", null,
                (url, value) -> false).findings().size());
        assertEquals(1, Zap.parse(CONFIG, report, har, opened, "app", "local", "2026-12-30T00:00:00Z", null,
                (url, value) -> true).findings().size());
    }
}
