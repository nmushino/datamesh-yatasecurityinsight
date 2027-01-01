package io.quarkusdroneshop.yata.probe;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.util.Map;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

/**
 * クライアントコンポーネントを使わずに1つだけ要求を送り、認証や TLS なしで応答が返るかを確かめる。
 * コンポーネントは「切断された」と「届かない」を区別できないため。
 */
final class Wire {

    /** ANSWERED は受け付けた、REFUSED は拒否された、CLOSED は接続口がない、UNKNOWN は判定できない。 */
    enum Reply { ANSWERED, REFUSED, CLOSED, UNKNOWN }

    static final short API_VERSIONS = 18;
    static final short METADATA = 3;

    private static final int TIMEOUT_MS = 5000;

    private Wire() {}

    static Reply plaintext(String address, short apiKey) {
        try (Socket socket = connect(address)) {
            return exchange(socket, apiKey);
        } catch (ConnectException e) {
            return Reply.CLOSED;
        } catch (IOException e) {
            return Reply.UNKNOWN;
        }
    }

    /** クライアント証明書を出さずに TLS でつなぐ。 */
    static Reply tlsWithoutCertificate(String address, Map<String, String> truststore) {
        try (Socket raw = connect(address)) {
            String host = address.substring(0, address.lastIndexOf(':'));
            SSLSocket socket = (SSLSocket) context(truststore).getSocketFactory()
                    .createSocket(raw, host, raw.getPort(), true);
            var parameters = socket.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parameters);
            try {
                socket.startHandshake();
            } catch (SSLException e) {
                // サーバー証明書を確かめられないのは、拒否ではなく試験の設定の問題
                return isTrustProblem(e) ? Reply.UNKNOWN : Reply.REFUSED;
            } catch (EOFException | SocketException e) {
                return Reply.UNKNOWN;
            }
            return exchange(socket, METADATA);
        } catch (ConnectException e) {
            return Reply.CLOSED;
        } catch (IOException | GeneralSecurityException e) {
            return Reply.UNKNOWN;
        }
    }

    private static boolean isTrustProblem(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof CertificateException) {
                return true;
            }
        }
        return false;
    }

    private static Socket connect(String address) throws IOException {
        int colon = address.lastIndexOf(':');
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(address.substring(0, colon),
                    Integer.parseInt(address.substring(colon + 1))), TIMEOUT_MS);
            socket.setSoTimeout(TIMEOUT_MS);
            return socket;
        } catch (IOException | RuntimeException e) {
            socket.close();
            throw e;
        }
    }

    private static Reply exchange(Socket socket, short apiKey) {
        try {
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(body);
            int correlationId = 0x59415441;
            byte[] clientId = "yata-probe".getBytes(StandardCharsets.UTF_8);
            out.writeShort(apiKey);
            out.writeShort(apiKey == METADATA ? 1 : 0);
            out.writeInt(correlationId);
            out.writeShort(clientId.length);
            out.write(clientId);
            if (apiKey == METADATA) {
                out.writeInt(0); // トピックを指定しない
            }
            DataOutputStream stream = new DataOutputStream(socket.getOutputStream());
            stream.writeInt(body.size());
            body.writeTo(stream);
            stream.flush();
            DataInputStream in = new DataInputStream(socket.getInputStream());
            int size = in.readInt();
            return size >= 4 && in.readInt() == correlationId ? Reply.ANSWERED : Reply.REFUSED;
        } catch (SocketTimeoutException e) {
            return Reply.UNKNOWN;
        } catch (IOException e) {
            return Reply.REFUSED; // 切断、TLS の警告
        }
    }

    /** 指定がなければ Java の標準の認証局を使う。 */
    static SSLContext context(Map<String, String> truststore) throws IOException, GeneralSecurityException {
        KeyStore store = null;
        if (truststore != null && truststore.containsKey("ssl.truststore.location")) {
            String location = truststore.get("ssl.truststore.location");
            String type = truststore.getOrDefault("ssl.truststore.type", "PKCS12");
            try (InputStream in = new FileInputStream(location)) {
                if ("PEM".equals(type)) {
                    store = KeyStore.getInstance("PKCS12");
                    store.load(null, null);
                    int i = 0;
                    for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                        store.setCertificateEntry("ca" + i++, c);
                    }
                } else {
                    store = KeyStore.getInstance(type);
                    store.load(in, truststore.getOrDefault("ssl.truststore.password", "").toCharArray());
                }
            }
        }
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, factory.getTrustManagers(), null);
        return context;
    }
}
