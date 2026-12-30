package io.quarkusdroneshop.yata.infrastructure.web;

import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.engine.AuthzProbe;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import java.io.IOException;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;

/** 権限の比較。期待値の保存は AdminApi。 */
@Path("/api/authz")
public class AuthzApi {

    private final Db db;
    private final Caller caller;

    AuthzApi(Db db, Caller caller) {
        this.db = db;
        this.caller = caller;
    }

    @GET
    @Path("/{name}")
    public Map<String, Object> saved(@PathParam("name") String name) {
        caller.target(name);
        Map<String, Object> row = db.first("SELECT value::jsonb AS saved FROM setting WHERE key = ?", "authz:" + name);
        Map<String, Object> result = new LinkedHashMap<>();
        if (row != null && row.get("saved") instanceof Map<?, ?> m) {
            m.forEach((k, v) -> result.put(String.valueOf(k), v));
        }
        return result;
    }

    @POST
    @Path("/{name}/run")
    public void run(@PathParam("name") String name) throws InterruptedException {
        caller.admin();
        Map<String, Object> target = caller.target(name);
        if (!"検証".equals(target.get("environment")) || !"ACTIVE".equals(target.get("status"))) {
            throw new BadRequestException("権限の比較は、承認された検証環境の対象だけで試せます");
        }
        if (db.stopped()) {
            throw new BadRequestException("緊急停止中です");
        }
        Object plan = saved(name).get("plan");
        var web = Db.tree(target.get("config")).path("web");
        if (plan == null || !web.has("baseUrl")) {
            throw new BadRequestException("画面の診断をする対象で、期待する権限を保存してから試します");
        }
        try {
            var cells = AuthzProbe.run(web.path("baseUrl").asText(), (String) target.get("ownership_token"),
                    Db.JSON.convertValue(plan, AuthzProbe.Plan.class), System::getenv);
            db.update("UPDATE setting SET value = ? WHERE key = ?", Db.tree(Map.of("plan", plan, "result", Map.of(
                    "at", OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString(), "by", caller.name(),
                    "cells", cells))).toString(), "authz:" + name);
        } catch (IOException | IllegalArgumentException e) {
            throw new BadRequestException("試せませんでした: " + e.getMessage());
        }
        db.audit(caller.name(), "権限の比較", name, null);
    }
}
