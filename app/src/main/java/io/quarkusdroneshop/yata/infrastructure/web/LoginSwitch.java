package io.quarkusdroneshop.yata.infrastructure.web;

import io.quarkus.security.identity.SecurityIdentity;
import io.quarkus.vertx.http.runtime.security.HttpSecurityPolicy;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.smallrye.mutiny.Uni;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import java.util.List;
import java.util.Set;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/**
 * 手元の開発でだけ、ログインを外す切り替え。外している間は、この Mac の利用者は誰でも管理者になる。
 * 手元モードで、ループバックだけで待ち受け、中継の後ろでないときにだけ効く。
 * 要求も、ループバックから localhost 宛てに来たものだけを通す (別の名前で向けてくる DNS の書き換えを防ぐ)。
 */
@ApplicationScoped
public class LoginSwitch implements HttpSecurityPolicy {

    static final String USER = "local-admin";
    private static final Set<String> LOOPBACK = Set.of("127.0.0.1", "localhost", "::1", "[::1]", "0:0:0:0:0:0:0:1");
    private static final List<String> ROLES = List.of("yata-admin", "yata-operator", "yata-viewer");

    private final Db db;
    private volatile Boolean off;

    @ConfigProperty(name = "yata.mode")
    String mode;

    @ConfigProperty(name = "quarkus.http.host")
    String host;

    @ConfigProperty(name = "quarkus.http.proxy.proxy-address-forwarding")
    boolean behindProxy;

    @ConfigProperty(name = "yata.oidc.ci-clients")
    java.util.Optional<java.util.List<String>> ciClients;

    /** Bearer トークンは、決めた CI のクライアントのものだけを受け付ける。 */
    private boolean clientAllowed(RoutingContext request, SecurityIdentity identity) {
        String header = request.request().getHeader("Authorization");
        if (header == null || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return true;
        }
        return identity.getPrincipal() instanceof org.eclipse.microprofile.jwt.JsonWebToken token
                && ciClients.orElse(java.util.List.of()).contains(String.valueOf((Object) token.getClaim("azp")));
    }

    LoginSwitch(Db db) {
        this.db = db;
    }

    public boolean available() {
        return mode.equals("local") && LOOPBACK.contains(host) && !behindProxy;
    }

    private boolean stored() {
        Boolean value = off;
        if (value == null) {
            value = db.first("SELECT 1 AS x FROM setting WHERE key = 'login_off' AND value = 'true'") != null;
            off = value;
        }
        return value;
    }

    void set(boolean value) {
        db.update("INSERT INTO setting (key, value) VALUES ('login_off', ?) "
                + "ON CONFLICT (key) DO UPDATE SET value = excluded.value", Boolean.toString(value));
        off = value;
    }

    private boolean fromThisMachine(RoutingContext request) {
        var from = request.request().remoteAddress();
        var to = request.request().authority();
        return from != null && to != null && LOOPBACK.contains(from.hostAddress()) && LOOPBACK.contains(to.host());
    }

    boolean off(RoutingContext request) {
        return available() && fromThisMachine(request) && stored();
    }

    @Override
    public String name() {
        return "yata";
    }

    @Override
    public Uni<CheckResult> checkPermission(RoutingContext request, Uni<SecurityIdentity> identity,
            AuthorizationRequestContext context) {
        Uni<Boolean> bypass = off != null ? Uni.createFrom().item(off(request))
                : context.runBlocking(request, identity, (r, i) -> off(r) ? CheckResult.PERMIT : CheckResult.DENY)
                        .map(CheckResult::isPermitted);
        return bypass.flatMap(yes -> yes ? CheckResult.permit()
                : identity.map(i -> ROLES.stream().anyMatch(i::hasRole) && clientAllowed(request, i)
                        ? CheckResult.PERMIT : CheckResult.DENY));
    }
}
