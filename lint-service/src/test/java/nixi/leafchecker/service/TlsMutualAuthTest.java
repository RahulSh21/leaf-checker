package nixi.leafchecker.service;

import nixi.leafchecker.model.Hashes;
import nixi.leafchecker.testkit.Exts;
import nixi.leafchecker.testkit.Keys;
import nixi.leafchecker.testkit.TbsCertBuilder;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The shipped {@code tls} profile: TLS 1.2/1.3 only, client certificate required (mTLS), bearer token still enforced. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "nixi.lint.policy-dir=../deploy/policy",
        "nixi.lint.approval-key-file=../deploy/demo/keys/approval-ed25519.key.pem",
        "nixi.lint.allowed-activations=PRODUCTION,SYNTHETIC_DEMO",
        "NIXI_LINT_TLS_CLIENT_AUTH=need",
        "management.server.port=0"})
@ActiveProfiles("tls")
@Import(LintApiTest.Config.class)
class TlsMutualAuthTest {
    static final String TOKEN = "tls-test-token";
    static final Path DIR;
    static final KeyPair CA = Keys.p256(), SERVER = Keys.p256(), CLIENT = Keys.p256(), ROGUE_CA = Keys.p256(), ROGUE = Keys.p256();
    static final byte[] CA_CERT, SERVER_CERT, CLIENT_CERT, ROGUE_CERT;

    static {
        try {
            DIR = Files.createTempDirectory("leaf-checker-tls");
            Instant nb = Instant.now().minusSeconds(60), na = nb.plus(Duration.ofDays(2));
            CA_CERT = new TbsCertBuilder().issuer("CN=Test TLS CA").subject("CN=Test TLS CA").publicKey(CA.getPublic()).validity(nb, na)
                    .signatureAlgorithm(Keys.sigAlgFor(CA.getPrivate()))
                    .ext(Exts.BC, true, Exts.basicConstraints(true, null)).ext(Exts.KU, true, Exts.keyUsage(KeyUsage.keyCertSign))
                    .ext(Exts.SKI, false, Exts.ski(Exts.keyId(CA.getPublic()))).sign(CA.getPrivate());
            SERVER_CERT = leaf("CN=localhost", SERVER, CA, "1.3.6.1.5.5.7.3.1", nb, na);
            CLIENT_CERT = leaf("CN=ca-signing-service", CLIENT, CA, "1.3.6.1.5.5.7.3.2", nb, na);
            ROGUE_CERT = leaf("CN=rogue", ROGUE, ROGUE_CA, "1.3.6.1.5.5.7.3.2", nb, na);
            Files.writeString(DIR.resolve("tls.crt"), pem("CERTIFICATE", SERVER_CERT));
            Files.writeString(DIR.resolve("tls.key"), pem("PRIVATE KEY", SERVER.getPrivate().getEncoded()));
            Files.writeString(DIR.resolve("client-ca.crt"), pem("CERTIFICATE", CA_CERT));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] leaf(String dn, KeyPair k, KeyPair issuer, String eku, Instant nb, Instant na) {
        return new TbsCertBuilder().issuer(issuer == CA ? "CN=Test TLS CA" : "CN=Rogue CA").subject(dn).publicKey(k.getPublic()).validity(nb, na)
                .signatureAlgorithm(Keys.sigAlgFor(issuer.getPrivate()))
                .ext(Exts.AKI, false, Exts.aki(Exts.keyId(issuer.getPublic())))
                .ext(Exts.KU, true, Exts.keyUsage(KeyUsage.digitalSignature)).ext(Exts.EKU, false, Exts.eku(eku))
                .ext(Exts.SAN, false, Exts.san(new GeneralName(GeneralName.dNSName, "localhost"))).sign(issuer.getPrivate());
    }

    static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der) + "\n-----END " + type + "-----\n";
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("NIXI_LINT_TLS_CERT", () -> "file:" + DIR.resolve("tls.crt"));
        r.add("NIXI_LINT_TLS_KEY", () -> "file:" + DIR.resolve("tls.key"));
        r.add("NIXI_LINT_TLS_CLIENT_CA", () -> "file:" + DIR.resolve("client-ca.crt"));
        r.add("nixi.lint.clients[0].id", () -> "ca");
        r.add("nixi.lint.clients[0].roles", () -> "LINT");
        r.add("nixi.lint.clients[0].token-sha256", () -> Hashes.sha256Hex(TOKEN.getBytes()));
    }

    @LocalServerPort int port;
    @org.springframework.boot.test.web.server.LocalManagementPort int managementPort;

    static HttpClient client(byte[] clientCert, KeyPair clientKey, String... protocols) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("ca", cf.generateCertificate(new java.io.ByteArrayInputStream(CA_CERT)));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        KeyManagerFactory kmf = null;
        if (clientCert != null) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, null);
            ks.setKeyEntry("client", clientKey.getPrivate(), "x".toCharArray(),
                    new Certificate[]{(X509Certificate) cf.generateCertificate(new java.io.ByteArrayInputStream(clientCert))});
            kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, "x".toCharArray());
        }
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf == null ? null : kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        SSLParameters p = new SSLParameters();
        if (protocols.length > 0) {
            p.setProtocols(protocols);
        }
        return HttpClient.newBuilder().sslContext(ctx).sslParameters(p).connectTimeout(Duration.ofSeconds(5)).build();
    }

    HttpResponse<String> get(HttpClient c, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("https://localhost:" + port + "/v1/profiles")).GET();
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        return c.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void mutualTlsWithBearerToken() throws Exception {
        HttpResponse<String> ok = get(client(CLIENT_CERT, CLIENT), TOKEN);
        assertThat(ok.statusCode()).isEqualTo(200);
        assertThat(ok.headers().firstValue("Strict-Transport-Security")).hasValueSatisfying(v -> assertThat(v).contains("max-age=31536000"));
        // mTLS alone is not enough: the bearer token is still required
        assertThat(get(client(CLIENT_CERT, CLIENT), null).statusCode()).isEqualTo(401);
    }

    @Test
    void handshakeRefusedWithoutTrustedClientCertificate() {
        assertThatThrownBy(() -> get(client(null, null), TOKEN)).isInstanceOfAny(SSLHandshakeException.class, IOException.class);
        assertThatThrownBy(() -> get(client(ROGUE_CERT, ROGUE), TOKEN)).isInstanceOfAny(SSLHandshakeException.class, IOException.class);
    }

    @Test
    void legacyProtocolsRefused() {
        assertThatThrownBy(() -> get(client(CLIENT_CERT, CLIENT, "TLSv1.1"), TOKEN)).isInstanceOfAny(SSLHandshakeException.class, IOException.class);
        assertThatThrownBy(() -> get(client(CLIENT_CERT, CLIENT, "TLSv1"), TOKEN)).isInstanceOfAny(SSLHandshakeException.class, IOException.class);
    }

    @Test
    void plainHttpRefused() throws Exception {
        // Tomcat answers plaintext on a TLS port with a bare 400 and serves nothing
        HttpClient plain = HttpClient.newHttpClient();
        HttpResponse<String> r;
        try {
            r = plain.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/v1/profiles"))
                    .header("Authorization", "Bearer " + TOKEN).GET().build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            return; // connection dropped: also acceptable
        }
        assertThat(r.statusCode()).isEqualTo(400);
        assertThat(r.body()).doesNotContain("synthetic-demo");
    }

    @Test
    void probesUseThePlainManagementPortWhichStaysLockedDown() throws Exception {
        HttpClient plain = HttpClient.newHttpClient();
        java.util.function.Function<String, HttpResponse<String>> get = p -> {
            try {
                return plain.send(HttpRequest.newBuilder(URI.create("http://localhost:" + managementPort + p)).GET().build(), HttpResponse.BodyHandlers.ofString());
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        assertThat(managementPort).isNotEqualTo(port);
        assertThat(get.apply("/actuator/health/liveness").statusCode()).isEqualTo(200);
        assertThat(get.apply("/actuator/health/readiness").statusCode()).isIn(200, 503);
        assertThat(get.apply("/actuator/prometheus").statusCode()).isIn(401, 403);
        assertThat(get.apply("/actuator/env").statusCode()).isIn(401, 403, 404);
        // the API itself is not served on the management port
        assertThat(get.apply("/v1/profiles").statusCode()).isIn(401, 403, 404);
    }
}
