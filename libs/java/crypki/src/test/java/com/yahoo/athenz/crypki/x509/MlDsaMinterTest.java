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
import org.testng.annotations.Test;

import javax.security.auth.x500.X500Principal;
import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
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
