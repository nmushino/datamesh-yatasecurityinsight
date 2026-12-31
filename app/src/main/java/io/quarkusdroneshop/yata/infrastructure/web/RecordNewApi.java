package io.quarkusdroneshop.yata.infrastructure.web;

import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.run.Recorder;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import java.io.IOException;
import java.util.Map;

/** 対象を登録する前の記録。条件は、登録した対象の記録 (RecordApi) と同じ。 */
@Path("/api/admin/record")
public class RecordNewApi {

    @jakarta.inject.Inject
    DummyApi dummy;

    private final Caller caller;
    private final Db db;
    private final Recorder recorder;
    private final LoginSwitch local;

    RecordNewApi(Caller caller, Db db, Recorder recorder, LoginSwitch local) {
        this.caller = caller;
        this.db = db;
        this.recorder = recorder;
        this.local = local;
    }

    @PUT
    public Map<String, String> start(RecordApi.Start body) throws IOException {
        caller.admin();
        if (!local.available()) {
            throw new BadRequestException("記録用のブラウザは、手元の起動だけで使えます。操作の記録 (HAR) を読み込んでください");
        }
        if (body == null || !"検証".equals(body.environment())) {
            throw new BadRequestException("記録できるのは、検証環境の対象だけです");
        }
        String url = recorder.start(body.url(), body.loginUrl());
        db.audit(caller.name(), "画面の記録を始める", "(登録前)", null);
        return Map.of("url", url);
    }

    @POST
    public Recorder.Recording stop() throws IOException {
        caller.admin();
        return dummy.withNames(recorder.stop());
    }

    @DELETE
    public void cancel() throws IOException {
        caller.admin();
        recorder.cancel();
    }
}
