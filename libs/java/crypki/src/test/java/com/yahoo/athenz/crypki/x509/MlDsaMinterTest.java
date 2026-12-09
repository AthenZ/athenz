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
package com.yahoo.athenz.crypki.x509;

import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.crypki.X509SignRequest;
import com.yahoo.athenz.crypki.signer.SigningKey;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.mockito.Mockito;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import javax.security.auth.x500.X500Principal;
import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.Date;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class MlDsaMinterTest {

    private static final Provider BC = new BouncyCastleProvider();

    @BeforeClass
    public void setup() {
        if (Security.getProvider(BC.getName()) == null) {
            Security.addProvider(BC);
        }
    }

    private static KeyPair mlDsaKeyPair(String paramSet) throws Exception {
        return KeyPairGenerator.getInstance(paramSet, BC).generateKeyPair();
    }

    private static SigningKey mlDsaCa(String paramSet, Provider provider) throws Exception {
        KeyPair kp = mlDsaKeyPair(paramSet);
        ContentSigner signer = new JcaContentSignerBuilder(paramSet).build(kp.getPrivate());
        X500Name name = new X500Name("CN=ml-dsa-ca,O=Athenz,C=US");
        Date now = new Date();
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(
                new JcaX509v3CertificateBuilder(name, BigInteger.ONE, now,
                        new Date(now.getTime() + 3600_000L), name, kp.getPublic()).build(signer));
        return new SigningKey("ca", kp.getPrivate(), cert, provider);
    }

    private static String mlDsaCsr(String paramSet) throws Exception {
        KeyPair kp = mlDsaKeyPair(paramSet);
        ContentSigner signer = new JcaContentSignerBuilder(paramSet).build(kp.getPrivate());
        return pem(new JcaPKCS10CertificationRequestBuilder(
                new X500Principal("CN=athenz.api,O=Athenz,C=US"), kp.getPublic()).build(signer).getEncoded());
    }

    private static String pem(byte[] der) throws Exception {
        StringWriter sw = new StringWriter();
        try (org.bouncycastle.openssl.jcajce.JcaPEMWriter w = new org.bouncycastle.openssl.jcajce.JcaPEMWriter(sw)) {
            w.writeObject(new org.bouncycastle.util.io.pem.PemObject("CERTIFICATE REQUEST", der));
        }
        return sw.toString();
    }

    @Test
    public void testMlDsaCaSignsMlDsaCsr() throws Exception {
        for (String paramSet : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
            SigningKey ca = mlDsaCa(paramSet, null);
            X509Certificate cert = new X509CertificateMinter(3600).signCertificate(
                    ca.getPrivateKey(), ca.getCaCertificate(),
                    X509SignRequest.builder().csrPem(mlDsaCsr(paramSet)).validitySeconds(60).build());
            assertNotNull(cert);
            cert.verify(ca.getCaCertificate().getPublicKey());
            assertTrue(cert.getSigAlgName().toUpperCase().startsWith("ML-DSA")
                    || cert.getSigAlgName().startsWith("2.16.840.1.101.3.4.3."));
            boolean[] ku = cert.getKeyUsage();
            assertTrue(ku[0]);
            assertFalse(ku[2], "keyEncipherment must not be set for ML-DSA");
        }
    }

    @Test
    public void testMlDsaKeyUsageAndSignatureAlgorithm() throws Exception {
        KeyPair kp = mlDsaKeyPair("ML-DSA-65");
        assertEquals(X509CertificateMinter.signatureAlgorithm(kp.getPrivate(), null), "ML-DSA-65");
        KeyUsage mlDsaKu = KeyUsage.getInstance(X509CertificateMinter.keyUsage(kp.getPublic()).toASN1Primitive());
        assertTrue(mlDsaKu.hasUsages(KeyUsage.digitalSignature));
        assertFalse(mlDsaKu.hasUsages(KeyUsage.keyEncipherment));
        KeyUsage nullKu = KeyUsage.getInstance(X509CertificateMinter.keyUsage(null).toASN1Primitive());
        assertTrue(nullKu.hasUsages(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        KeyUsage rsaKu = KeyUsage.getInstance(X509CertificateMinter.keyUsage(
                Crypto.extractPublicKey(Crypto.generateRSAPrivateKey(2048))).toASN1Primitive());
        assertTrue(rsaKu.hasUsages(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
    }

    @Test
    public void testGenericMlDsaKeyAlgorithmUsesCaParameterSet() throws Exception {
        SigningKey ca = mlDsaCa("ML-DSA-87", null);
        java.security.PrivateKey generic = new java.security.PrivateKey() {
            public String getAlgorithm() { return "ML-DSA"; }
            public String getFormat() { return null; }
            public byte[] getEncoded() { return null; }
        };
        assertEquals(X509CertificateMinter.signatureAlgorithm(generic, ca.getCaCertificate()), "ML-DSA-87");
        assertEquals(X509CertificateMinter.signatureAlgorithm(generic, null), "ML-DSA");

        // CA certificate whose public key reports only the generic ML-DSA name
        X509Certificate genericCaCert = Mockito.mock(X509Certificate.class);
        Mockito.when(genericCaCert.getPublicKey()).thenReturn(
                publicKey("ML-DSA", ca.getCaCertificate().getPublicKey().getEncoded()));
        assertEquals(X509CertificateMinter.signatureAlgorithm(generic, genericCaCert), "ML-DSA-87");

        // CA certificate with a non ML-DSA key keeps the generic name
        X509Certificate rsaCaCert = Mockito.mock(X509Certificate.class);
        Mockito.when(rsaCaCert.getPublicKey()).thenReturn(
                Crypto.extractPublicKey(Crypto.generateRSAPrivateKey(2048)));
        assertEquals(X509CertificateMinter.signatureAlgorithm(generic, rsaCaCert), "ML-DSA");
    }

    @Test
    public void testMlDsaParameterSet() throws Exception {
        for (String paramSet : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
            byte[] encoded = mlDsaKeyPair(paramSet).getPublic().getEncoded();
            assertEquals(X509CertificateMinter.mlDsaParameterSet(publicKey("ML-DSA", encoded)), paramSet);
            assertEquals(X509CertificateMinter.mlDsaParameterSet(
                    publicKey("2.16.840.1.101.3.4.3.17", encoded)), paramSet);
        }
        assertNull(X509CertificateMinter.mlDsaParameterSet(null));
        assertNull(X509CertificateMinter.mlDsaParameterSet(
                Crypto.extractPublicKey(Crypto.generateRSAPrivateKey(2048))));

        // no or invalid encoding falls back to the algorithm name
        assertEquals(X509CertificateMinter.mlDsaParameterSet(publicKey("ml-dsa-65", null)), "ML-DSA-65");
        assertEquals(X509CertificateMinter.mlDsaParameterSet(
                publicKey("ML-DSA-44", new byte[]{1, 2, 3})), "ML-DSA-44");
        assertNull(X509CertificateMinter.mlDsaParameterSet(publicKey("ML-DSA", null)));
        assertNull(X509CertificateMinter.mlDsaParameterSet(publicKey("RSA", null)));
    }

    private static PublicKey publicKey(String algorithm, byte[] encoded) {
        return new PublicKey() {
            public String getAlgorithm() { return algorithm; }
            public String getFormat() { return "X.509"; }
            public byte[] getEncoded() { return encoded; }
        };
    }

    /** HSM style private key that only reports the generic ML-DSA algorithm name. */
    static final class GenericMlDsaPrivateKey implements java.security.PrivateKey {
        final java.security.PrivateKey delegate;
        GenericMlDsaPrivateKey(java.security.PrivateKey delegate) { this.delegate = delegate; }
        public String getAlgorithm() { return "ML-DSA"; }
        public String getFormat() { return null; }
        public byte[] getEncoded() { return null; }
    }

    /** Generic ML-DSA signature that signs with the key wrapped by GenericMlDsaPrivateKey. */
    public static final class GenericMlDsaSignatureSpi extends java.security.SignatureSpi {
        private final java.security.Signature signature;
        public GenericMlDsaSignatureSpi() throws Exception {
            signature = java.security.Signature.getInstance("ML-DSA", BC);
        }
        protected void engineInitVerify(PublicKey publicKey) throws java.security.InvalidKeyException {
            signature.initVerify(publicKey);
        }
        protected void engineInitSign(java.security.PrivateKey privateKey) throws java.security.InvalidKeyException {
            if (!(privateKey instanceof GenericMlDsaPrivateKey)) {
                throw new java.security.InvalidKeyException("unsupported key");
            }
            signature.initSign(((GenericMlDsaPrivateKey) privateKey).delegate);
        }
        protected void engineUpdate(byte b) throws java.security.SignatureException { signature.update(b); }
        protected void engineUpdate(byte[] b, int off, int len) throws java.security.SignatureException {
            signature.update(b, off, len);
        }
        protected byte[] engineSign() throws java.security.SignatureException { return signature.sign(); }
        protected boolean engineVerify(byte[] sig) throws java.security.SignatureException {
            return signature.verify(sig);
        }
        @Deprecated
        protected void engineSetParameter(String param, Object value) { }
        @Deprecated
        protected Object engineGetParameter(String param) { return null; }
    }

    @Test
    public void testSignCertificateWithGenericMlDsaKeyUsesCaParameterSet() throws Exception {
        Provider generic = new Provider("GenericMlDsaHsm", "1.0", "generic ML-DSA key") {
        };
        generic.put("Signature.ML-DSA", GenericMlDsaSignatureSpi.class.getName());
        Security.addProvider(generic);
        try {
            SigningKey ca = mlDsaCa("ML-DSA-87", null);
            X509Certificate cert = new X509CertificateMinter(3600).signCertificate(
                    new GenericMlDsaPrivateKey(ca.getPrivateKey()), ca.getCaCertificate(),
                    X509SignRequest.builder().csrPem(mlDsaCsr("ML-DSA-87")).validitySeconds(60).build());
            cert.verify(ca.getCaCertificate().getPublicKey(), BC);
            // the parameter set comes from the CA certificate: ML-DSA-87
            assertEquals(cert.getSigAlgOID(), "2.16.840.1.101.3.4.3.19");
        } finally {
            Security.removeProvider("GenericMlDsaHsm");
        }
    }

    @Test
    public void testMlDsaLeafSigningWithGenericOnlyProvider() throws Exception {
        // provider that only exposes the generic ML-DSA signature, as some HSM providers do
        Provider genericOnly = new Provider("GenericMlDsa", "1.0", "generic ML-DSA only") {
        };
        genericOnly.put("Signature.ML-DSA", BC.getService("Signature", "ML-DSA").getClassName());
        expectThrows(java.security.NoSuchAlgorithmException.class,
                () -> java.security.Signature.getInstance("ML-DSA-65", genericOnly));

        SigningKey ca = mlDsaCa("ML-DSA-65", genericOnly);
        String pem = new X509CertificateMinter(3600).sign(ca,
                X509SignRequest.builder().csrPem(mlDsaCsr("ML-DSA-65")).validitySeconds(60).build());
        X509Certificate cert = Crypto.loadX509Certificate(pem);
        cert.verify(ca.getCaCertificate().getPublicKey(), BC);
        // the certificate carries the parameter specific ML-DSA-65 algorithm identifier
        assertEquals(cert.getSigAlgOID(), "2.16.840.1.101.3.4.3.18");
    }

    @Test
    public void testContentSignerUsesKeyProvider() throws Exception {
        SigningKey ca = mlDsaCa("ML-DSA-65", BC);
        assertNotNull(X509CertificateMinter.contentSigner(ca.getPrivateKey(), ca.getProvider(),
                ca.getCaCertificate()));
        assertNotNull(X509CertificateMinter.contentSigner(ca.getPrivateKey()));
        assertEquals(ca.getProvider(), BC);
        assertNull(new SigningKey("x", ca.getPrivateKey(), ca.getCaCertificate()).getProvider());
    }

    @Test
    public void testContentSignerFailure() throws Exception {
        SigningKey ca = mlDsaCa("ML-DSA-65", null);
        java.security.PrivateKey bad = new java.security.PrivateKey() {
            public String getAlgorithm() { return "ML-DSA-65"; }
            public String getFormat() { return null; }
            public byte[] getEncoded() { return null; }
        };
        expectThrows(com.yahoo.athenz.crypki.CrypkiException.class,
                () -> X509CertificateMinter.contentSigner(bad, BC, ca.getCaCertificate()));
    }
}
