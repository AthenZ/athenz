/*
 * Copyright The Athenz Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.yahoo.athenz.container;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.BCSSLParameters;
import org.bouncycastle.jsse.BCSSLSocket;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.eclipse.jetty.ee10.servlet.ServletContextHandler;
import org.eclipse.jetty.ee10.servlet.ServletHolder;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.SecureRequestCustomizer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.testng.annotations.AfterClass;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.concurrent.atomic.AtomicLong;

import static org.testng.Assert.*;

/**
 * End-to-end tests for the athenz.ssl_provider setting: a jetty server built by
 * AthenzJettyContainer.createSSLContextObject must accept ML-DSA client certificates
 * issued by an ML-DSA CA when the BCJSSE provider is configured.
 */
public class AthenzSslProviderTest {

    private static final char[] PASSWORD = "changeit".toCharArray();
    private static final String MLDSA65 = "ML-DSA-65";
    private static final AtomicLong SERIAL = new AtomicLong(System.currentTimeMillis());

    private KeyPair caKeyPair;
    private X509Certificate caCert;
    private X509Certificate serverCaCert;
    private File tempDir;

    @BeforeClass
    public void setUp() throws Exception {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        tempDir = Files.createTempDirectory("athenz-ssl-provider").toFile();

        caKeyPair = generateKeyPair(MLDSA65);
        caCert = issueCertificate("cn=Athenz ML-DSA CA", caKeyPair.getPublic(), "cn=Athenz ML-DSA CA",
                caKeyPair.getPrivate(), MLDSA65, true);

        // the server certificate is issued by a separate ec ca, as is the case
        // for zts where only the client (service identity) certificates are ml-dsa

        KeyPair serverCaKeyPair = generateKeyPair("EC");
        serverCaCert = issueCertificate("cn=Athenz Server CA", serverCaKeyPair.getPublic(), "cn=Athenz Server CA",
                serverCaKeyPair.getPrivate(), "SHA256withECDSA", true);
        KeyPair serverKeyPair = generateKeyPair("EC");
        X509Certificate serverCert = issueCertificate("cn=localhost", serverKeyPair.getPublic(),
                "cn=Athenz Server CA", serverCaKeyPair.getPrivate(), "SHA256withECDSA", false);

        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("server", serverKeyPair.getPrivate(), PASSWORD,
                new X509Certificate[] { serverCert, serverCaCert });
        writeKeyStore(keyStore, "keystore.pkcs12");

        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(null, null);
        trustStore.setCertificateEntry("ca", caCert);
        writeKeyStore(trustStore, "truststore.pkcs12");
    }

    @AfterClass
    public void tearDown() {
        File[] files = tempDir.listFiles();
        if (files != null) {
            for (File file : files) {
                assertTrue(file.delete());
            }
        }
        assertTrue(tempDir.delete());
    }

    @AfterMethod
    public void cleanup() {
        System.clearProperty(AthenzConsts.ATHENZ_PROP_KEYSTORE_PATH);
        System.clearProperty(AthenzConsts.ATHENZ_PROP_KEYSTORE_TYPE);
        System.clearProperty(AthenzConsts.ATHENZ_PROP_KEYSTORE_PASSWORD);
        System.clearProperty(AthenzConsts.ATHENZ_PROP_KEYMANAGER_PASSWORD);
        System.clearProperty(AthenzConsts.ATHENZ_PROP_TRUSTSTORE_PATH);
        System.clearProperty(AthenzConsts.ATHENZ_PROP_TRUSTSTORE_TYPE);
        System.clearProperty(AthenzConsts.ATHENZ_PROP_TRUSTSTORE_PASSWORD);
        System.clearProperty(AthenzConsts.ATHENZ_PROP_SSL_PROVIDER);
        System.clearProperty(AthenzConsts.ATHENZ_PROP_SSL_SIGNATURE_SCHEMES);
    }

    @Test
    public void testDefaultProviderNotChanged() {
        AthenzJettyContainer container = new AthenzJettyContainer();
        SslContextFactory.Server sslContextFactory = container.createSSLContextObject(false);
        assertNull(sslContextFactory.getProvider());
        assertNotEquals(sslContextFactory.getKeyManagerFactoryAlgorithm(), AthenzJettyContainer.PKIX_ALGORITHM);
        assertNull(sslContextFactory.getKeyStoreProvider());
        assertNull(sslContextFactory.getTrustStoreProvider());
    }

    @Test
    public void testBcJsseProviderSettings() {
        System.setProperty(AthenzConsts.ATHENZ_PROP_SSL_PROVIDER, "bcjsse");
        AthenzJettyContainer container = new AthenzJettyContainer();
        SslContextFactory.Server sslContextFactory = container.createSSLContextObject(false);
        assertEquals(sslContextFactory.getProvider(), BouncyCastleJsseProvider.PROVIDER_NAME);
        assertEquals(sslContextFactory.getKeyManagerFactoryAlgorithm(), AthenzJettyContainer.PKIX_ALGORITHM);
        assertEquals(sslContextFactory.getTrustManagerFactoryAlgorithm(), AthenzJettyContainer.PKIX_ALGORITHM);
        assertEquals(sslContextFactory.getKeyStoreProvider(), BouncyCastleProvider.PROVIDER_NAME);
        assertEquals(sslContextFactory.getTrustStoreProvider(), BouncyCastleProvider.PROVIDER_NAME);
        assertNotNull(Security.getProvider(BouncyCastleJsseProvider.PROVIDER_NAME));
        assertNotNull(Security.getProvider(BouncyCastleProvider.PROVIDER_NAME));
        assertEquals(((AthenzSslContextFactory) sslContextFactory).getSignatureSchemes(),
                AthenzJettyContainer.BCJSSE_DEFAULT_SIGNATURE_SCHEMES.split(","));

        // calling it again with the providers already registered is a no-op for registration

        sslContextFactory = container.createSSLContextObject(false);
        assertEquals(sslContextFactory.getProvider(), BouncyCastleJsseProvider.PROVIDER_NAME);
    }

    @Test
    public void testBcJsseProviderRegistersMissingProviders() {
        Security.removeProvider(BouncyCastleJsseProvider.PROVIDER_NAME);
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
        try {
            AthenzJettyContainer container = new AthenzJettyContainer();
            AthenzSslContextFactory sslContextFactory = new AthenzSslContextFactory();
            container.configureSslProvider(sslContextFactory, BouncyCastleJsseProvider.PROVIDER_NAME);
            assertNotNull(Security.getProvider(BouncyCastleJsseProvider.PROVIDER_NAME));
            assertNotNull(Security.getProvider(BouncyCastleProvider.PROVIDER_NAME));

            // bc providers are added at the end, not ahead of the jdk providers

            assertNotEquals(Security.getProviders()[0].getName(), BouncyCastleProvider.PROVIDER_NAME);
            assertNotEquals(Security.getProviders()[0].getName(), BouncyCastleJsseProvider.PROVIDER_NAME);
        } finally {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.addProvider(new BouncyCastleProvider());
            }
        }
    }

    @Test
    public void testBcJsseKeepsDefaultProviderForNonPkcs12Stores() {
        AthenzJettyContainer container = new AthenzJettyContainer();
        AthenzSslContextFactory sslContextFactory = new AthenzSslContextFactory();
        sslContextFactory.setKeyStoreType("JKS");
        sslContextFactory.setTrustStoreType("JKS");
        container.configureSslProvider(sslContextFactory, BouncyCastleJsseProvider.PROVIDER_NAME);
        assertNull(sslContextFactory.getKeyStoreProvider());
        assertNull(sslContextFactory.getTrustStoreProvider());

        sslContextFactory = new AthenzSslContextFactory();
        sslContextFactory.setKeyStoreType("pkcs12");
        sslContextFactory.setTrustStoreType("JKS");
        container.configureSslProvider(sslContextFactory, BouncyCastleJsseProvider.PROVIDER_NAME);
        assertEquals(sslContextFactory.getKeyStoreProvider(), BouncyCastleProvider.PROVIDER_NAME);
        assertNull(sslContextFactory.getTrustStoreProvider());
    }

    @Test
    public void testBcJsseCustomSignatureSchemes() {
        System.setProperty(AthenzConsts.ATHENZ_PROP_SSL_SIGNATURE_SCHEMES, "ecdsa_secp256r1_sha256,mldsa65");
        AthenzJettyContainer container = new AthenzJettyContainer();
        AthenzSslContextFactory sslContextFactory = new AthenzSslContextFactory();
        container.configureSslProvider(sslContextFactory, BouncyCastleJsseProvider.PROVIDER_NAME);
        assertEquals(sslContextFactory.getSignatureSchemes(), new String[] { "ecdsa_secp256r1_sha256", "mldsa65" });
    }

    @Test
    public void testSignatureSchemesIgnoredForNonBcEngine() throws Exception {
        AthenzSslContextFactory sslContextFactory = new AthenzSslContextFactory();
        sslContextFactory.setSignatureSchemes(new String[] { "mldsa65" });
        sslContextFactory.setWantClientAuth(true);
        SSLContext sunContext = SSLContext.getInstance("TLS", "SunJSSE");
        sunContext.init(null, null, null);
        javax.net.ssl.SSLEngine sslEngine = sunContext.createSSLEngine();
        sslEngine.setUseClientMode(false);
        sslContextFactory.customize(sslEngine);
        assertTrue(sslEngine.getWantClientAuth());
    }

    @Test
    public void testBcJsseWithoutMlDsaSchemesRejectsMlDsaClientCertificate() throws Exception {
        System.setProperty(AthenzConsts.ATHENZ_PROP_SSL_SIGNATURE_SCHEMES,
                "ecdsa_secp256r1_sha256,rsa_pss_rsae_sha256");
        Server server = startServer();
        try {
            int port = ((ServerConnector) server.getConnectors()[0]).getLocalPort();
            KeyPair clientKeyPair = generateKeyPair(MLDSA65);
            X509Certificate clientCert = issueCertificate("cn=athenz.api", clientKeyPair.getPublic(),
                    "cn=Athenz ML-DSA CA", caKeyPair.getPrivate(), MLDSA65, false);
            String response = sendRequest(port, clientKeyPair.getPrivate(), clientCert);
            assertTrue(response.contains("no client certificate"), response);
        } finally {
            server.stop();
        }
    }

    @Test
    public void testRegisteredProvider() {
        AthenzJettyContainer container = new AthenzJettyContainer();
        AthenzSslContextFactory sslContextFactory = new AthenzSslContextFactory();
        container.configureSslProvider(sslContextFactory, "SunJSSE");
        assertEquals(sslContextFactory.getProvider(), "SunJSSE");
    }

    @Test
    public void testEmptyProvider() {
        AthenzJettyContainer container = new AthenzJettyContainer();
        AthenzSslContextFactory sslContextFactory = new AthenzSslContextFactory();
        container.configureSslProvider(sslContextFactory, "");
        assertNull(sslContextFactory.getProvider());
        container.configureSslProvider(sslContextFactory, null);
        assertNull(sslContextFactory.getProvider());
    }

    @Test
    public void testUnknownProvider() {
        System.setProperty(AthenzConsts.ATHENZ_PROP_SSL_PROVIDER, "UnknownJSSE");
        AthenzJettyContainer container = new AthenzJettyContainer();
        try {
            container.createSSLContextObject(false);
            fail();
        } catch (IllegalArgumentException ex) {
            assertTrue(ex.getMessage().contains("UnknownJSSE"));
        }
    }

    @Test
    public void testBcJsseAcceptsMlDsaClientCertificate() throws Exception {
        assertClientCertificateAccepted(MLDSA65, MLDSA65);
    }

    @Test
    public void testBcJsseAcceptsMlDsa44And87ClientCertificates() throws Exception {
        assertClientCertificateAccepted("ML-DSA-44", "ML-DSA-44");
        assertClientCertificateAccepted("ML-DSA-87", "ML-DSA-87");
    }

    @Test
    public void testBcJsseAcceptsEcAndRsaClientCertificates() throws Exception {
        assertClientCertificateAccepted("EC", "EC");
        assertClientCertificateAccepted("RSA", "RSA");
    }

    private void assertClientCertificateAccepted(final String keyAlgorithm, final String expectedAlgorithm)
            throws Exception {

        Server server = startServer();
        try {
            int port = ((ServerConnector) server.getConnectors()[0]).getLocalPort();

            KeyPair clientKeyPair = generateKeyPair(keyAlgorithm);
            X509Certificate clientCert = issueCertificate("cn=athenz.api", clientKeyPair.getPublic(),
                    "cn=Athenz ML-DSA CA", caKeyPair.getPrivate(), MLDSA65, false);

            String response = sendRequest(port, clientKeyPair.getPrivate(), clientCert);
            assertTrue(response.startsWith("HTTP/1.1 200"), response);
            assertTrue(response.contains("subject=CN=athenz.api"), response);
            assertTrue(response.contains("keyAlgorithm=" + expectedAlgorithm), response);
        } finally {
            server.stop();
        }
    }

    private Server startServer() throws Exception {

        System.setProperty(AthenzConsts.ATHENZ_PROP_KEYSTORE_PATH, new File(tempDir, "keystore.pkcs12").getPath());
        System.setProperty(AthenzConsts.ATHENZ_PROP_KEYSTORE_TYPE, "PKCS12");
        System.setProperty(AthenzConsts.ATHENZ_PROP_KEYSTORE_PASSWORD, new String(PASSWORD));
        System.setProperty(AthenzConsts.ATHENZ_PROP_KEYMANAGER_PASSWORD, new String(PASSWORD));
        System.setProperty(AthenzConsts.ATHENZ_PROP_TRUSTSTORE_PATH, new File(tempDir, "truststore.pkcs12").getPath());
        System.setProperty(AthenzConsts.ATHENZ_PROP_TRUSTSTORE_TYPE, "PKCS12");
        System.setProperty(AthenzConsts.ATHENZ_PROP_TRUSTSTORE_PASSWORD, new String(PASSWORD));
        System.setProperty(AthenzConsts.ATHENZ_PROP_SSL_PROVIDER, BouncyCastleJsseProvider.PROVIDER_NAME);

        AthenzJettyContainer container = new AthenzJettyContainer();
        SslContextFactory.Server sslContextFactory = container.createSSLContextObject(false);

        Server server = new Server();
        HttpConfiguration httpConfig = new HttpConfiguration();
        SecureRequestCustomizer customizer = new SecureRequestCustomizer();
        customizer.setSniHostCheck(false);
        httpConfig.addCustomizer(customizer);

        ServerConnector connector = new ServerConnector(server,
                new SslConnectionFactory(sslContextFactory, "http/1.1"),
                new HttpConnectionFactory(httpConfig));
        connector.setHost("127.0.0.1");
        connector.setPort(0);
        server.addConnector(connector);

        ServletContextHandler context = new ServletContextHandler();
        context.addServlet(new ServletHolder(new ClientCertServlet()), "/*");
        server.setHandler(context);
        server.start();
        return server;
    }

    private String sendRequest(int port, PrivateKey clientKey, X509Certificate clientCert) throws Exception {

        // the bc pkcs12 keystore returns bc key objects that bcjsse can sign with.
        // the default jdk keystore returns jdk ml-dsa keys on jdks that support them

        KeyStore clientKeyStore = KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME);
        clientKeyStore.load(null, null);
        clientKeyStore.setKeyEntry("client", clientKey, PASSWORD, new X509Certificate[] { clientCert, caCert });
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", BouncyCastleJsseProvider.PROVIDER_NAME);
        kmf.init(clientKeyStore, PASSWORD);

        KeyStore clientTrustStore = KeyStore.getInstance("PKCS12");
        clientTrustStore.load(null, null);
        clientTrustStore.setCertificateEntry("ca", serverCaCert);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", BouncyCastleJsseProvider.PROVIDER_NAME);
        tmf.init(clientTrustStore);

        SSLContext sslContext = SSLContext.getInstance("TLSv1.3", BouncyCastleJsseProvider.PROVIDER_NAME);
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);

        try (SSLSocket socket = (SSLSocket) sslContext.getSocketFactory().createSocket("127.0.0.1", port)) {
            socket.setSoTimeout(30000);
            socket.setEnabledProtocols(new String[] { "TLSv1.3" });

            // the bc client, unlike go's crypto/tls, does not enable ml-dsa by default

            BCSSLSocket bcSocket = (BCSSLSocket) socket;
            BCSSLParameters parameters = bcSocket.getParameters();
            String[] schemes = AthenzJettyContainer.BCJSSE_DEFAULT_SIGNATURE_SCHEMES.split(",");
            parameters.setSignatureSchemes(schemes);
            parameters.setSignatureSchemesCert(schemes);
            bcSocket.setParameters(parameters);
            socket.startHandshake();

            OutputStream out = socket.getOutputStream();
            out.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.UTF_8));
            out.flush();

            InputStream in = socket.getInputStream();
            ByteArrayOutputStream response = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int read;
            while ((read = in.read(buffer)) != -1) {
                response.write(buffer, 0, read);
            }
            return response.toString(StandardCharsets.UTF_8);
        }
    }

    private static KeyPair generateKeyPair(final String algorithm) throws Exception {
        KeyPairGenerator generator;
        switch (algorithm) {
            case "EC":
                generator = KeyPairGenerator.getInstance("EC");
                generator.initialize(new ECGenParameterSpec("secp256r1"));
                break;
            case "RSA":
                generator = KeyPairGenerator.getInstance("RSA");
                generator.initialize(2048);
                break;
            default:
                generator = KeyPairGenerator.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME);
                break;
        }
        return generator.generateKeyPair();
    }

    private static X509Certificate issueCertificate(final String subject, java.security.PublicKey publicKey,
            final String issuer, PrivateKey issuerKey, final String signatureAlgorithm, boolean ca) throws Exception {

        Date now = new Date();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name(issuer),
                BigInteger.valueOf(SERIAL.incrementAndGet()), new Date(now.getTime() - 60000),
                new Date(now.getTime() + 3600000), new X500Name(subject), publicKey);
        if (ca) {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        } else {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(
                    new KeyPurposeId[] { KeyPurposeId.id_kp_clientAuth, KeyPurposeId.id_kp_serverAuth }));
        }
        return new JcaX509CertificateConverter().setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(builder.build(new JcaContentSignerBuilder(signatureAlgorithm)
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME).build(issuerKey)));
    }

    private void writeKeyStore(KeyStore keyStore, final String name) throws Exception {
        try (FileOutputStream out = new FileOutputStream(new File(tempDir, name))) {
            keyStore.store(out, PASSWORD);
        }
    }

    static class ClientCertServlet extends HttpServlet {
        @Override
        protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
            X509Certificate[] certs = (X509Certificate[]) request.getAttribute("jakarta.servlet.request.X509Certificate");
            response.setContentType("text/plain");
            if (certs == null || certs.length == 0) {
                response.getWriter().print("no client certificate");
                return;
            }
            // jdks with native ml-dsa support only report the generic ML-DSA
            // name so we re-create the key with bc to get the parameter set
            String keyAlgorithm = BouncyCastleProvider.getPublicKey(
                    SubjectPublicKeyInfo.getInstance(certs[0].getPublicKey().getEncoded())).getAlgorithm();
            response.getWriter().print("subject=" + certs[0].getSubjectX500Principal().getName()
                    + "\nkeyAlgorithm=" + keyAlgorithm);
        }
    }
}
