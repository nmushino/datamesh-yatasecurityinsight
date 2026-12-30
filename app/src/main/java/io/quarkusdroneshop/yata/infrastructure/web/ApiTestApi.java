package io.quarkusdroneshop.yata.infrastructure.web;

import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.engine.ApiProbe;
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

/** API の試験。呼ぶ API と期待値の保存は AdminApi。 */
@Path("/api/apitest")
public class ApiTestApi {

    private final Db db;
    private final Caller caller;

    ApiTestApi(Db db, Caller caller) {
        this.db = db;
        this.caller = caller;
    }

    @GET
    @Path("/{name}")
    public Map<String, Object> saved(@PathParam("name") String name) {
        caller.target(name);
        Map<String, Object> row = db.first("SELECT value::jsonb AS saved FROM setting WHERE key = ?", "apitest:" + name);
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
            throw new BadRequestException("API の試験は、承認された検証環境の対象だけで試せます");
        }
        if (db.stopped()) {
            throw new BadRequestException("緊急停止中です");
        }
        Object plan = saved(name).get("plan");
        var web = Db.tree(target.get("config")).path("web");
        if (plan == null || !web.has("baseUrl")) {
            throw new BadRequestException("画面の診断をする対象で、呼ぶ API を保存してから試します");
        }
        try {
            var result = ApiProbe.run(web.path("baseUrl").asText(), (String) target.get("ownership_token"),
                    Db.JSON.convertValue(plan, ApiProbe.Plan.class), System::getenv);
            db.update("UPDATE setting SET value = ? WHERE key = ?", Db.tree(Map.of("plan", plan, "result", Map.of(
                    "at", OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString(), "by", caller.name(),
                    "cells", result.cells(), "issues", result.issues()))).toString(), "apitest:" + name);
        } catch (IOException | IllegalArgumentException e) {
            throw new BadRequestException("試せませんでした: " + e.getMessage());
        }
        db.audit(caller.name(), "API の試験", name, null);
    }
}
