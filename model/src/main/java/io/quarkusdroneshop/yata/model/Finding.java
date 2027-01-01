package io.quarkusdroneshop.yata.model;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;

/** evidence には、個人情報、パスワード、本文などの値を入れない。件数と名前だけ。 */
public record Finding(String checkId, String severity, String location, String summary,
                      Map<String, Object> evidence, String fingerprint) {

    public static Finding of(String engine, String checkId, String severity, String location, String summary,
                             Map<String, Object> evidence) {
        // 利用者、コンポーネント、CVE が違えば、同じ場所でも別の指摘。バージョンは含めない
        StringBuilder parts = new StringBuilder(String.join("\n", engine, checkId, location));
        for (String name : new String[] {"principal", "component", "cve"}) {
            Object value = evidence.get(name);
            parts.append('\n').append(value == null ? "" : value);
        }
        String key = parts.toString();
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
            return new Finding(checkId, severity, location, summary, evidence, HexFormat.of().formatHex(hash, 0, 16));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
