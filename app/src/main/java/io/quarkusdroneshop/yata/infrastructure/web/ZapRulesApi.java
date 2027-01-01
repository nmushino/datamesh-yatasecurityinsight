package io.quarkusdroneshop.yata.infrastructure.web;

import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.engine.ZapRules;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import java.io.IOException;
import java.util.List;
import java.util.Optional;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/** ZAP の検査ルールの今のバージョンと公開バージョンを見せ、管理者の指示で取り込む。 */
@Path("/api/admin/zap-rules")
public class ZapRulesApi {

    private final Db db;
    private final Caller caller;

    @ConfigProperty(name = "yata.zap.runner")
    String runner;
    @ConfigProperty(name = "yata.zap.image")
    String image;
    @ConfigProperty(name = "yata.zap.addons-dir")
    Optional<String> addonsDir;
    @ConfigProperty(name = "yata.zap.versions-url")
    Optional<String> versionsUrl;

    ZapRulesApi(Db db, Caller caller) {
        this.db = db;
        this.caller = caller;
    }

    @GET
    public List<ZapRules.Rule> status() {
        caller.admin();
        return call(ZapRules::status);
    }

    @POST
    public List<String> update() {
        caller.admin();
        if (db.stopped()) {
            throw new BadRequestException("緊急停止中は取り込めません");
        }
        List<String> files = call(ZapRules::update);
        if (!files.isEmpty()) {
            db.audit(caller.name(), "ZAP の検査ルールの取り込み", null, String.join(", ", files));
        }
        return files;
    }

    private interface Action<T> {
        T run(String runner, String image, java.nio.file.Path directory, String versionsUrl)
                throws IOException, InterruptedException;
    }

    private <T> T call(Action<T> action) {
        if (addonsDir.isEmpty() || versionsUrl.isEmpty()) {
            throw new BadRequestException("置き場所 (YATA_ZAP_ADDONS) か一覧の URL (YATA_ZAP_VERSIONS_URL) がありません");
        }
        try {
            return action.run(runner, image, java.nio.file.Path.of(addonsDir.get()).toAbsolutePath(),
                    versionsUrl.get());
        } catch (IOException e) {
            throw new BadRequestException("ルールを確かめられないか、取り込めません: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BadRequestException("中断しました");
        }
    }
}
