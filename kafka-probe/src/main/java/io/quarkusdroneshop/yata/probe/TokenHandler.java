package io.quarkusdroneshop.yata.probe;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.UnsupportedCallbackException;
import javax.security.auth.login.AppConfigurationEntry;
import org.apache.kafka.common.errors.AuthenticationException;
import org.apache.kafka.common.security.auth.AuthenticateCallbackHandler;
import org.apache.kafka.common.security.auth.SaslExtensions;
import org.apache.kafka.common.security.auth.SaslExtensionsCallback;
import org.apache.kafka.common.security.oauthbearer.OAuthBearerToken;
import org.apache.kafka.common.security.oauthbearer.OAuthBearerTokenCallback;

/**
 * 渡されたトークンを、手元で検証せずに Kafka へ送る。
 * Kafka の標準の処理は期限切れなどを送る前に弾くので、ブローカーが拒否するかを確かめられないため。
 */
public final class TokenHandler implements AuthenticateCallbackHandler {

    private String token;

    static String jaas(String token) {
        // JWT に使われる文字だけを許し、JAAS の設定に別の内容が混ざらないようにする
        if (!token.matches("[A-Za-z0-9._~+/=-]+")) {
            throw new IllegalArgumentException("トークンの形式が違います");
        }
        return "org.apache.kafka.common.security.oauthbearer.OAuthBearerLoginModule required token=\"" + token + "\";";
    }

    /** client credentials でトークンを取る。認可サーバーが認証情報を拒んだ場合は、認証の拒否として扱う。 */
    static String fetch(Config.Oauth oauth, Map<String, String> truststore) {
        try {
            String form = "grant_type=client_credentials&client_id=" + encode(oauth.clientId())
                    + "&client_secret=" + encode(oauth.clientSecret());
            var request = HttpRequest.newBuilder(URI.create(oauth.tokenUrl())).timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form)).build();
            var builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5));
            if (truststore.containsKey("ssl.truststore.location")) {
                builder.sslContext(Wire.context(truststore));
            }
            try (HttpClient http = builder.build()) {
                var response = http.send(request, HttpResponse.BodyHandlers.ofString());
                var body = new ObjectMapper().readTree(response.body());
                int status = response.statusCode();
                if (status == 200 && body.hasNonNull("access_token")) {
                    return body.get("access_token").asText();
                }
                String error = body.path("error").asText();
                if ((status == 400 || status == 401)
                        && Set.of("invalid_client", "unauthorized_client", "invalid_grant").contains(error)) {
                    throw new AuthenticationException("認可サーバーが拒否しました: " + error);
                }
                throw new IllegalStateException("認可サーバーの応答が想定と違います: HTTP " + status);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    @Override
    public void configure(Map<String, ?> configs, String mechanism, List<AppConfigurationEntry> entries) {
        token = (String) entries.get(0).getOptions().get("token");
    }

    @Override
    public void handle(Callback[] callbacks) throws UnsupportedCallbackException {
        for (Callback callback : callbacks) {
            if (callback instanceof OAuthBearerTokenCallback tokenCallback) {
                tokenCallback.token(bearer());
            } else if (callback instanceof SaslExtensionsCallback extensions) {
                extensions.extensions(SaslExtensions.empty());
            } else {
                throw new UnsupportedCallbackException(callback);
            }
        }
    }

    private OAuthBearerToken bearer() {
        long lifetime = System.currentTimeMillis() + Duration.ofHours(1).toMillis();
        String value = token;
        return new OAuthBearerToken() {
            @Override
            public String value() {
                return value;
            }

            @Override
            public Set<String> scope() {
                return Set.of();
            }

            @Override
            public long lifetimeMs() {
                return lifetime;
            }

            @Override
            public String principalName() {
                return "yata-probe";
            }

            @Override
            public Long startTimeMs() {
                return null;
            }
        };
    }

    @Override
    public void close() {}
}
