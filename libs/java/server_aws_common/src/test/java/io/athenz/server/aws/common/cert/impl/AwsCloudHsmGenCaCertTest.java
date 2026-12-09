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
package io.athenz.server.aws.common.cert.impl;

import com.amazonaws.cloudhsm.jce.provider.CloudHsmProvider;
import com.amazonaws.cloudhsm.jce.provider.KeyStoreWithAttributes;
import com.amazonaws.cloudhsm.jce.provider.StubKeyStoreSpi;
import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.x509.X509CaCertificateGenerator;
import com.yahoo.athenz.crypki.x509.X509CaConfig;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class AwsCloudHsmGenCaCertTest {

    private static final Provider BC = new BouncyCastleProvider();

    private Path dir;
    private Path pin;
    private CloudHsmProvider hsm;
    private ByteArrayOutputStream stdout;
    private ByteArrayOutputStream stderr;

    @BeforeMethod
    public void setup() throws Exception {
        dir = Files.createTempDirectory("gen-cacert");
        pin = dir.resolve("pin");
        Files.writeString(pin, "crypto-user:example-pin\n");
        hsm = new CloudHsmProvider();
        // the stub HSM signs through BouncyCastle implementations
        for (String name : new String[]{"SHA256withECDSA", "SHA256withRSA"}) {
            hsm.put("Signature." + name, BC.getService("Signature", name).getClassName());
        }
        hsm.put("Signature.ML-DSA", BC.getService("Signature", "ML-DSA").getClassName());
        Security.addProvider(hsm);
        stdout = new ByteArrayOutputStream();
        stderr = new ByteArrayOutputStream();
    }

    @AfterMethod
    public void reset() {
        StubKeyStoreSpi.key = null;
        StubKeyStoreSpi.publicKey = null;
        CloudHsmProvider.failLogin = false;
        KeyStoreWithAttributes.returnNonPrivateKey = false;
        KeyStoreWithAttributes.returnNullKey = false;
        Security.removeProvider(CloudHsmProvider.PROVIDER_NAME);
    }

    private static KeyPair keyPair(String algorithm) throws Exception {
        if ("EC".equals(algorithm)) {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec("secp256r1"));
            return gen.generateKeyPair();
        }
        return KeyPairGenerator.getInstance(algorithm, BC).generateKeyPair();
    }

    private void hsmKey(KeyPair kp) {
        StubKeyStoreSpi.key = kp.getPrivate();
        StubKeyStoreSpi.publicKey = kp.getPublic();
    }

    private Path config(String json) throws Exception {
        Path file = dir.resolve("ca.json");
        Files.writeString(file, json);
        return file;
    }

    private Path defaultConfig() throws Exception {
        return config("{\"CommonName\":\"Athenz ML-DSA CA\",\"Organization\":\"Athenz\","
                + "\"KeyLabel\":\"athenz-mldsa-ca\",\"UserPinPath\":\"" + pin + "\"}");
    }

    private int run(String... args) {
        stdout.reset();
        stderr.reset();
        return AwsCloudHsmGenCaCert.run(args, new PrintStream(stdout, true, StandardCharsets.UTF_8),
                new PrintStream(stderr, true, StandardCharsets.UTF_8));
    }

    private String out() {
        return stdout.toString(StandardCharsets.UTF_8);
    }

    private String err() {
        return stderr.toString(StandardCharsets.UTF_8);
    }

    @Test
    public void testGenerateMlDsaCaThenReuse() throws Exception {
        KeyPair kp = keyPair("ML-DSA-65");
        hsmKey(kp);
        Path outFile = dir.resolve("ca.pem");
        assertEquals(run("-config", defaultConfig().toString(), "-out", outFile.toString(), "-uri", "spiffe://athenz/ca"), 0, err());

        String pem = out().trim();
        assertEquals(Files.readString(outFile).trim(), pem);
        assertEquals(PosixFilePermissions.toString(Files.getPosixFilePermissions(outFile)), "rw-r--r--");
        assertTrue(err().contains("unable to read file " + outFile));
        assertTrue(err().contains("new x509 CA cert written to " + outFile));

        X509Certificate cert = Crypto.loadX509Certificate(pem);
        X509CertificateHolder holder = new X509CertificateHolder(cert.getEncoded());
        assertEquals(holder.getSubject().toString(),
                "C=ZZ,O=Athenz,OU=OrganizationUnitName,CN=Athenz ML-DSA CA");
        assertEquals(KeyUsage.fromExtensions(holder.getExtensions()).getBytes()[0] & 0xff,
                KeyUsage.keyCertSign | KeyUsage.digitalSignature | KeyUsage.cRLSign);
        assertEquals(GeneralNames.fromExtensions(holder.getExtensions(), Extension.subjectAlternativeName)
                .getNames().length, 1);
        assertEquals(cert.getPublicKey().getEncoded(), kp.getPublic().getEncoded());
        assertTrue(hsm.loggedIn);

        // second run returns the existing certificate unchanged
        assertEquals(run("-config", defaultConfig().toString(), "-out", outFile.toString()), 0, err());
        assertEquals(out().trim(), pem);
        assertFalse(err().contains("written"));
        assertFalse(err().contains("warning"));

        // a valid certificate for a different key is still returned, with a warning
        hsmKey(keyPair("ML-DSA-65"));
        assertEquals(run("-config", defaultConfig().toString(), "-out", outFile.toString()), 0, err());
        assertEquals(out().trim(), pem);
        assertTrue(err().contains("does not match the public key of athenz-mldsa-ca"));
    }

    @Test
    public void testGenerateEcWithoutSan() throws Exception {
        hsmKey(keyPair("EC"));
        Path outFile = dir.resolve("ec.pem");
        assertEquals(run("--config=" + defaultConfig(), "-out=" + outFile), 0, err());
        X509CertificateHolder holder = new X509CertificateHolder(
                Crypto.loadX509Certificate(out()).getEncoded());
        assertNull(holder.getExtension(Extension.subjectAlternativeName));
    }

    @Test
    public void testRegeneratesUnparseableAndExpiredCertificates() throws Exception {
        KeyPair kp = keyPair("EC");
        hsmKey(kp);
        Path outFile = dir.resolve("ca.pem");
        Files.writeString(outFile, "not a certificate");
        assertEquals(run("-config", defaultConfig().toString(), "-out", outFile.toString()), 0, err());
        assertTrue(err().contains("unable to parse x509 certificate in " + outFile));
        String first = out().trim();
        assertEquals(Files.readString(outFile).trim(), first);

        Files.writeString(outFile, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        assertEquals(run("-config", defaultConfig().toString(), "-out", outFile.toString()), 0, err());
        assertTrue(err().contains("unable to parse x509 certificate"));

        String expired = X509CaCertificateGenerator.generate(new X509CaConfig().setValidityPeriod(60),
                kp.getPrivate(), null, kp.getPublic(), null,
                Instant.now().minusSeconds(7200), null);
        Files.writeString(outFile, expired);
        assertEquals(run("-config", defaultConfig().toString(), "-out", outFile.toString()), 0, err());
        assertTrue(err().contains("invalid x509 CA certificate"));
        assertNotEquals(out().trim(), expired.trim());
    }

    @Test
    public void testSymbolicLinkOutputIsNotFollowed() throws Exception {
        hsmKey(keyPair("EC"));
        Path target = dir.resolve("unrelated.txt");
        Files.writeString(target, "unrelated data");
        Path outFile = dir.resolve("ca-link.pem");
        Files.createSymbolicLink(outFile, target);
        assertEquals(run("-config", defaultConfig().toString(), "-out", outFile.toString()), 0, err());
        assertTrue(err().contains("new CA cert generated, but unable to write to file"));
        assertNotNull(Crypto.loadX509Certificate(out()));
        // the symlink target was not truncated or replaced
        assertEquals(Files.readString(target), "unrelated data");
        assertTrue(Files.isSymbolicLink(outFile));
    }

    @Test
    public void testWriteFailureStillPrintsCertificate() throws Exception {
        hsmKey(keyPair("EC"));
        Path outFile = dir.resolve("missing-dir").resolve("ca.pem");
        assertEquals(run("-config", defaultConfig().toString(), "-out", outFile.toString()), 0, err());
        assertTrue(err().contains("new CA cert generated, but unable to write to file"));
        assertTrue(err().contains("cert generated: -----BEGIN CERTIFICATE-----"));
        assertNotNull(Crypto.loadX509Certificate(out()));
    }

    @Test
    public void testFailures() throws Exception {
        assertEquals(run(), 1);
        assertTrue(err().contains("no CA cert configuration file specified"));

        assertEquals(run("-config", dir.resolve("missing.json").toString()), 1);
        assertTrue(err().contains("Unable to load CA config"));

        assertEquals(run("-config", config("{\"UserPinPath\":\"" + pin + "\"}").toString()), 1);
        assertTrue(err().contains("KeyLabel is required"));

        assertEquals(run("-config", config("{\"KeyLabel\":\"k\"}").toString()), 1);
        assertTrue(err().contains("UserPinPath is required"));

        // private key missing from the HSM
        assertEquals(run("-config", defaultConfig().toString()), 1);
        assertTrue(err().contains("CloudHSM JCE private key not found for label athenz-mldsa-ca"), err());

        // public key missing from the HSM
        StubKeyStoreSpi.key = keyPair("EC").getPrivate();
        assertEquals(run("-config", defaultConfig().toString()), 1);
        assertTrue(err().contains("CloudHSM JCE public key not found for label athenz-mldsa-ca"), err());

        CloudHsmProvider.failLogin = true;
        assertEquals(run("-config", defaultConfig().toString()), 1);
        assertTrue(err().contains("login denied"), err());
    }

    @Test
    public void testCloudHsmJceMissing() throws Exception {
        try (MockedStatic<AwsCloudHsmClient> client = Mockito.mockStatic(AwsCloudHsmClient.class,
                Mockito.CALLS_REAL_METHODS)) {
            client.when(AwsCloudHsmClient::cloudHsmJcePresent).thenReturn(false);
            assertEquals(run("-config", defaultConfig().toString()), 1);
            assertTrue(err().contains("CloudHSM JCE provider is not on the classpath"));
        }
    }

    @Test
    public void testPublicKeyLookup() throws Exception {
        KeyPair kp = keyPair("EC");
        StubKeyStoreSpi.publicKey = kp.getPublic();
        assertEquals(AwsCloudHsmClient.loadCloudHsmJcePublicKey("label", new char[]{'p'}), kp.getPublic());
        KeyStoreWithAttributes.returnNonPrivateKey = true;
        expectThrows(CrypkiException.class,
                () -> AwsCloudHsmClient.loadCloudHsmJcePublicKey("label", new char[]{'p'}));
    }

    @Test
    public void testParseArgs() {
        AwsCloudHsmGenCaCert.Options options = AwsCloudHsmGenCaCert.parseArgs(new String[0]);
        assertEquals(options.config, "");
        assertEquals(options.out, AwsCloudHsmGenCaCert.DEFAULT_CA_OUT_PATH);
        assertEquals(options.uri, "");

        options = AwsCloudHsmGenCaCert.parseArgs(new String[]{"-config", "c.json", "--out", "o.pem",
                "-uri=spiffe://a", "extra", "-config", "ignored"});
        assertEquals(options.config, "c.json");
        assertEquals(options.out, "o.pem");
        assertEquals(options.uri, "spiffe://a");

        options = AwsCloudHsmGenCaCert.parseArgs(new String[]{"--", "-config", "x"});
        assertEquals(options.config, "");

        options = AwsCloudHsmGenCaCert.parseArgs(new String[]{"-", "-config", "x"});
        assertEquals(options.config, "");

        assertTrue(AwsCloudHsmGenCaCert.parseArgs(new String[]{"-h"}).help);
        assertTrue(AwsCloudHsmGenCaCert.parseArgs(new String[]{"--help", "-bogus"}).help);

    }

    @Test
    public void testUsageExitCodes() {
        assertEquals(run("-h"), 0);
        assertTrue(err().startsWith("Usage of AwsCloudHsmGenCaCert:"));
        assertEquals(out(), "");

        assertEquals(run("-bogus"), 2);
        assertTrue(err().startsWith("flag provided but not defined: -bogus"));

        assertEquals(run("-config"), 2);
        assertTrue(err().startsWith("flag needs an argument: -config"));

        // removed Go flags are rejected
        assertEquals(run("-skip-hostname"), 2);
        assertTrue(err().startsWith("flag provided but not defined: -skip-hostname"));
    }

    @Test
    public void testExistingCertificateHelpers() throws Exception {
        PrintStream err = new PrintStream(stderr, true, StandardCharsets.UTF_8);
        assertNull(AwsCloudHsmGenCaCert.existingCertificate(dir.resolve("none"), Instant.now(), err));
        assertTrue(err().contains("unable to read file"));
    }
}
