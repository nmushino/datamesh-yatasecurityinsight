package io.quarkusdroneshop.yata.infrastructure.web;

import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.run.Recorder;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import java.io.IOException;
import java.util.Map;

/** 記録用のブラウザ。手元の起動で、検証環境の対象だけに使える。 */
@Path("/api/admin/targets/{name}/record")
public class RecordApi {

    @jakarta.inject.Inject
    DummyApi dummy;

    private final Caller caller;
    private final Db db;
    private final Recorder recorder;
    private final LoginSwitch local;

    RecordApi(Caller caller, Db db, Recorder recorder, LoginSwitch local) {
        this.caller = caller;
        this.db = db;
        this.recorder = recorder;
        this.local = local;
    }

    public record Start(String url, String loginUrl, String environment) {}

    @PUT
    public Map<String, String> start(@PathParam("name") String name, Start body) throws IOException {
        caller.admin();
        Map<String, Object> target = caller.target(name);
        // ブラウザの画面は、この Mac のポートで開く。ほかの利用者に使わせない
        if (!local.available()) {
            throw new BadRequestException("記録用のブラウザは、手元の起動だけで使えます。操作の記録 (HAR) を読み込んでください");
        }
        if (!"検証".equals(target.get("environment"))) {
            throw new BadRequestException("記録できるのは、検証環境の対象だけです");
        }
        String url = recorder.start(body == null ? null : body.url(), body == null ? null : body.loginUrl());
        db.audit(caller.name(), "画面の記録を始める", name, null);
        return Map.of("url", url);
    }

    /** 記録を終えて、通ったパスを返す。 */
    @POST
    public Recorder.Recording stop(@PathParam("name") String name) throws IOException {
        caller.admin();
        caller.target(name);
        return dummy.withNames(recorder.stop());
    }

    @DELETE
    public void cancel(@PathParam("name") String name) throws IOException {
        caller.admin();
        caller.target(name);
        recorder.cancel();
    }
}
