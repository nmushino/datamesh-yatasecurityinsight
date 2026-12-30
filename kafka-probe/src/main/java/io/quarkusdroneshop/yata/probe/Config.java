package io.quarkusdroneshop.yata.probe;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 試験の設定。秘密の値は書かず、${env:名前} で環境変数から読む。${dir} は設定ファイルのあるフォルダー。
 *
 * @param mode       local または official
 * @param truststore サーバー証明書を確かめるためのクライアント設定 (ssl.truststore.*)
 * @param listeners  調べる接続先 (host:port)。TLS と認証なしの確認に使う
 * @param admin      管理用の利用者 (印のトピックの確認、ACL の確認、おとりデータの削除)
 * @param topics     試験専用の空のトピック。派生トピック (DLQ、再試行用) も並べる。実行の最後に中身を消す
 * @param methods    認証方式ごとの利用者
 * @param stances    個人情報を見てはいけない立場。空なら到達試験をしない
 * @param schema     スキーマの互換性の確認。null ならしない
 */
public record Config(String mode, Map<String, String> truststore, List<String> listeners, Client admin,
                     List<String> topics, List<Method> methods, List<Stance> stances, Schema schema) {

    /** @param oauth OAuth の場合だけ指定する。properties には SASL_SSL と OAUTHBEARER を書く */
    public record Client(String principal, String bootstrap, Map<String, String> properties, Oauth oauth) {}

    /**
     * token を指定すると、そのトークンをそのまま Kafka に送る (改ざん、期限切れ、止める前に発行したもの)。
     * 指定しなければ、tokenUrl から client credentials で取得する。
     */
    public record Oauth(String tokenUrl, String clientId, String clientSecret, String token) {}

    /**
     * @param type    scram、mtls、oauth
     * @param allowed 読み書きを許可した利用者 (対照確認に使う)
     * @param denied  認証できるが、試験用トピックを読み書きできないはずの利用者
     * @param invalid 誤った認証情報
     * @param expired 期限切れの認証情報 (scram には期限がないので不要)
     * @param revoked 止めた利用者
     */
    public record Method(String name, String type, Client allowed, Client denied, Client invalid, Client expired,
                         Client revoked) {}

    public record Stance(String name, Client client) {}

    public record Schema(String registryUrl, String subject, String incompatibleSchemaFile, String schemaType) {}

    public static final String MARKER_TOPIC = "yata.scan-allowed";

    public static Config load(Path file, UnaryOperator<String> env) throws IOException {
        String dir = file.toAbsolutePath().getParent().toString();
        Matcher m = Pattern.compile("\\$\\{(dir|env:([A-Za-z0-9_]+))}").matcher(Files.readString(file));
        ObjectMapper mapper = new ObjectMapper();
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String value = m.group(2) == null ? dir : env.apply(m.group(2));
            if (value == null) {
                throw new IllegalArgumentException("環境変数がありません: " + m.group(2));
            }
            // JSON の文字列の中に入れるので、引用符や改行を逃がす
            String quoted = mapper.writeValueAsString(value);
            m.appendReplacement(out, Matcher.quoteReplacement(quoted.substring(1, quoted.length() - 1)));
        }
        m.appendTail(out);
        Config c = mapper.readValue(out.toString(), Config.class);
        c.validate();
        return c;
    }

    void validate() {
        require("local".equals(mode) || "official".equals(mode), "mode は local か official です");
        require(admin != null, "admin がありません");
        require(listeners != null && !listeners.isEmpty(), "listeners がありません");
        require(topics != null && !topics.isEmpty(), "topics がありません");
        require(methods != null && !methods.isEmpty(), "methods がありません");
        for (Method method : methods) {
            require(method.allowed() != null && method.denied() != null && method.invalid() != null,
                    method.name() + ": allowed、denied、invalid は必須です");
        }
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new IllegalArgumentException(message);
        }
    }
}
