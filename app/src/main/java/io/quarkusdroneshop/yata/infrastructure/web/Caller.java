package io.quarkusdroneshop.yata.infrastructure.web;

import io.quarkus.security.identity.SecurityIdentity;
import io.quarkusdroneshop.yata.domain.access.Access;
import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.RequestScoped;
import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.NotFoundException;
import java.util.Map;

/** いまの利用者。権限は要求のたびに確かめる。 */
@RequestScoped
public class Caller {

    private final SecurityIdentity identity;
    private final Db db;

    private final LoginSwitch login;
    private final RoutingContext request;

    Caller(SecurityIdentity identity, Db db, LoginSwitch login, RoutingContext request) {
        this.login = login;
        this.request = request;
        this.identity = identity;
        this.db = db;
    }

    boolean loginOff() {
        return login.off(request);
    }

    Access access() {
        if (login.off(request)) {
            return db.access(LoginSwitch.USER, true, true);
        }
        return db.access(identity.getPrincipal().getName(), identity.hasRole("yata-admin"),
                identity.hasRole("yata-operator"));
    }

    String name() {
        return login.off(request) ? LoginSwitch.USER : identity.getPrincipal().getName();
    }

    /**
     * 消す、権限を変える、などの操作は、ログインしてから時間がたっていれば、ログインし直してもらう。
     * ログインを外した手元の開発では確かめない。
     */
    Access freshAdmin() {
        Access access = admin();
        if (reauthMinutes > 0 && !login.off(request)) {
            Object at = identity.getPrincipal() instanceof org.eclipse.microprofile.jwt.JsonWebToken token
                    ? token.getClaim("auth_time") : null;
            if (!(at instanceof Number || at instanceof jakarta.json.JsonNumber)
                    || java.time.Instant.now().getEpochSecond() - Long.parseLong(at.toString()) > reauthMinutes * 60L) {
                throw new ForbiddenException("REAUTH");
            }
        }
        return access;
    }

    @org.eclipse.microprofile.config.inject.ConfigProperty(name = "yata.reauth-minutes")
    int reauthMinutes;

    Access admin() {
        Access access = access();
        require(access.admin());
        return access;
    }

    /** 見られないサイトの対象は、ないものとして扱う。 */
    Map<String, Object> target(String name) {
        Map<String, Object> row = db.first("SELECT * FROM target WHERE name = ?", name);
        if (row == null || !access().sees((String) row.get("site"))) {
            throw new NotFoundException();
        }
        return row;
    }

    Map<String, Object> operated(String name) {
        Map<String, Object> row = target(name);
        require(access().operates((String) row.get("site")));
        return row;
    }

    static void require(boolean allowed) {
        if (!allowed) {
            throw new ForbiddenException();
        }
    }
}
