package io.quarkusdroneshop.yata.infrastructure.run;

import io.quarkusdroneshop.yata.infrastructure.data.Db;
import io.quarkusdroneshop.yata.infrastructure.engine.Containers;
import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/** 記録用のコンテナを、1つだけ動かす。15分で自分で終わる。 */
@ApplicationScoped
public class Recorder {

    private static final String NAME = "yata-record";

    @ConfigProperty(name = "yata.zap.runner")
    String runner;

    @ConfigProperty(name = "yata.recorder.image")
    String image;

    public synchronized String start(String url, String loginUrl) throws IOException {
        URI base = web(url);
        TreeSet<String> hosts = new TreeSet<>(List.of(base.getHost()));
        TreeSet<String> forward = new TreeSet<>();
        for (URI each : loginUrl == null || loginUrl.isBlank() ? List.of(base) : List.of(base, web(loginUrl))) {
            hosts.add(each.getHost());
            if (each.getHost().equals("localhost") || each.getHost().equals("127.0.0.1")) {
                forward.add(String.valueOf(each.getPort() > 0 ? each.getPort() : each.getScheme().equals("https") ? 443 : 80));
            }
        }
        byte[] random = new byte[4];
        new SecureRandom().nextBytes(random);
        String password = HexFormat.of().formatHex(random);
        cancel();
        int code = Containers.run(List.of(runner, "run", "-d", "--rm", "--pull", "never", "--name", NAME,
                "-p", "127.0.0.1::6080", "-e", "START_URL=" + base, "-e", "ALLOWED_HOSTS=" + String.join(",", hosts),
                "-e", "FORWARD_PORTS=" + String.join(",", forward), "-e", "VNC_PASSWORD", image),
                Map.of("VNC_PASSWORD", password)).code();
        if (code != 0) {
            throw new IllegalArgumentException("記録用のコンテナを起動できません。イメージを作ってください: "
                    + "podman build -t localhost/yata-recorder recorder");
        }
        String port = Containers.run(List.of(runner, "port", NAME, "6080"), Map.of()).out().strip();
        ready(URI.create("http://" + port + "/screen.html"));
        return "http://" + port + "/screen.html#password=" + password;
    }

    /** 起動した直後は、画面の配信が始まっていない。配信されるまで待つ。 */
    private void ready(URI screen) throws IOException {
        var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1)).build();
        var request = HttpRequest.newBuilder(screen).timeout(Duration.ofSeconds(2)).build();
        for (int i = 0; i < 60; i++) {
            try {
                if (client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode() == 200) {
                    return;
                }
            } catch (IOException e) {
                // まだ始まっていない
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            try {
                Thread.sleep(250);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        cancel();
        throw new IllegalArgumentException("記録用のブラウザの画面が始まりません。もう一度試してください");
    }

    public synchronized List<Map<String, Object>> stop() throws IOException {
        var result = Containers.run(List.of(runner, "exec", NAME, "node", "-e",
                "fetch('http://127.0.0.1:8090').then(r=>r.text()).then(t=>process.stdout.write(t))"), Map.of());
        if (result.code() != 0) {
            throw new IllegalArgumentException("記録していません (15分を過ぎると終わります)");
        }
        cancel();
        List<Map<String, Object>> out = new ArrayList<>();
        Db.JSON.readTree(result.out()).forEach(n -> out.add(Map.of("method", n.path("method").asText(),
                "path", n.path("path").asText(), "document", n.path("document").asBoolean(),
                "status", n.path("status").asInt())));
        return out;
    }

    public synchronized void cancel() throws IOException {
        Containers.run(List.of(runner, "rm", "-f", "-t", "0", "--ignore", NAME), Map.of());
    }

    private static URI web(String value) {
        URI uri = value == null ? null : URI.create(value.strip());
        if (uri == null || uri.getHost() == null || uri.getUserInfo() != null
                || !("http".equals(uri.getScheme()) || "https".equals(uri.getScheme()))) {
            throw new IllegalArgumentException("画面の URL を http か https で指定してください");
        }
        return uri;
    }
}
