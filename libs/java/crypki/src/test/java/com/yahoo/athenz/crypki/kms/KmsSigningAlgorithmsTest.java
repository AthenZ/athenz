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
package com.yahoo.athenz.crypki.kms;

import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.X509SignRequest;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

/**
 * Signs real certificates through {@link KmsCrypkiSigner} with a fake KMS that
 * signs like Cloud KMS would for each key type, then verifies the leaf against
 * the CA key and checks the signature algorithm declared in the certificate.
 */
public class KmsSigningAlgorithmsTest {

    private static final String OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";
    private static final String OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";
    private static final String OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4";
    private static final String OID_RSA_SHA256 = "1.2.840.113549.1.1.11";
    private static final String OID_RSA_SHA512 = "1.2.840.113549.1.1.13";
    private static final String OID_RSA_PSS = "1.2.840.113549.1.1.10";

    @DataProvider(name = "algorithms")
    public Object[][] algorithms() {
        return new Object[][]{
                {"SHA256withECDSA", "EC", "secp256r1", OID_ECDSA_SHA256},
                {"SHA384withECDSA", "EC", "secp384r1", OID_ECDSA_SHA384},
                {"SHA512withECDSA", "EC", "secp521r1", OID_ECDSA_SHA512},
                {"SHA256withRSA", "RSA", "2048", OID_RSA_SHA256},
                {"SHA512withRSA", "RSA", "2048", OID_RSA_SHA512},
                {"SHA256withRSAandMGF1", "RSA", "2048", OID_RSA_PSS},
                {"SHA512withRSAandMGF1", "RSA", "2048", OID_RSA_PSS},
        };
    }

    @Test(dataProvider = "algorithms")
    public void testLeafSignedAndVerifiedForKeyType(String algorithm, String keyType, String keyParam,
            String expectedOid) throws Exception {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance(keyType);
        if ("EC".equals(keyType)) {
            generator.initialize(new ECGenParameterSpec(keyParam));
        } else {
            generator.initialize(Integer.parseInt(keyParam));
        }
        KeyPair caKeys = generator.generateKeyPair();
        X509Certificate ca = selfSignedCa(caKeys, algorithm);

        List<String> signedWith = new ArrayList<>();
        KmsClient kms = new KmsClient() {
            @Override
            public byte[] sign(String keyId, byte[] data, String signingAlgorithm) {
                signedWith.add(signingAlgorithm);
                try {
                    ContentSigner signer = new JcaContentSignerBuilder(signingAlgorithm)
                            .setProvider("BC").build(caKeys.getPrivate());
                    signer.getOutputStream().write(data);
                    return signer.getSignature();
                } catch (Exception ex) {
                    throw new CrypkiException("sign failed", ex);
                }
            }

            @Override
            public PublicKey getPublicKey(String keyId) {
                return caKeys.getPublic();
            }

            @Override
            public X509Certificate getCaCertificate(String keyId) {
                return ca;
            }

            @Override
            public String getSigningAlgorithm(String keyId) {
                return algorithm;
            }
        };

        KmsCrypkiSigner signer = new KmsCrypkiSigner(kms, "k", 60);
        String csr = Crypto.generateX509CSR(Crypto.generateRSAPrivateKey(2048),
                "CN=svc,O=Athenz,C=US", null);
        String pem = signer.sign(X509SignRequest.builder().csrPem(csr).keyId("k").validitySeconds(60).build());

        X509Certificate leaf = Crypto.loadX509Certificate(pem);
        leaf.verify(caKeys.getPublic());
        assertEquals(leaf.getSigAlgOID(), expectedOid);
        assertEquals(signedWith, List.of(algorithm));
        assertTrue(leaf.getIssuerX500Principal().equals(ca.getSubjectX500Principal()));
    }

    @Test
    public void testRefusesToSignWhenCaDoesNotMatchKmsKey() throws Exception {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair kmsKeys = generator.generateKeyPair();
        KeyPair otherKeys = generator.generateKeyPair();
        X509Certificate wrongCa = selfSignedCa(otherKeys, "SHA256withRSA");
        X509Certificate rightCa = selfSignedCa(kmsKeys, "SHA256withRSA");
        int[] publicKeyCalls = {0};
        X509Certificate[] ca = {wrongCa};
        KmsClient kms = new KmsClient() {
            @Override
            public byte[] sign(String keyId, byte[] data, String signingAlgorithm) {
                try {
                    ContentSigner signer = new JcaContentSignerBuilder(signingAlgorithm)
                            .setProvider("BC").build(kmsKeys.getPrivate());
                    signer.getOutputStream().write(data);
                    return signer.getSignature();
                } catch (Exception ex) {
                    throw new CrypkiException("sign failed", ex);
                }
            }

            @Override
            public PublicKey getPublicKey(String keyId) {
                publicKeyCalls[0]++;
                return kmsKeys.getPublic();
            }

            @Override
            public X509Certificate getCaCertificate(String keyId) {
                return ca[0];
            }

            @Override
            public String getSigningAlgorithm(String keyId) {
                return "SHA256withRSA";
            }
        };
        KmsCrypkiSigner signer = new KmsCrypkiSigner(kms, "k", 60);
        String csr = Crypto.generateX509CSR(Crypto.generateRSAPrivateKey(2048),
                "CN=svc,O=Athenz,C=US", null);
        X509SignRequest request = X509SignRequest.builder().csrPem(csr).keyId("k").validitySeconds(60).build();

        expectThrows(CrypkiException.class, () -> signer.sign(request));
        expectThrows(CrypkiException.class, () -> signer.sign(request));
        assertEquals(publicKeyCalls[0], 2);

        ca[0] = rightCa;
        assertTrue(signer.sign(request).contains("BEGIN CERTIFICATE"));
        assertTrue(signer.sign(request).contains("BEGIN CERTIFICATE"));
        assertEquals(publicKeyCalls[0], 3);

        ca[0] = null;
        KmsCrypkiSigner fresh = new KmsCrypkiSigner(kms, "k", 60);
        expectThrows(CrypkiException.class, () -> fresh.verifyCaMatchesKey("k", null));
    }

    @Test
    public void testSdkFailuresBecomeCrypkiException() throws Exception {
        KmsClient denied = new KmsClient() {
            @Override
            public byte[] sign(String keyId, byte[] data, String signingAlgorithm) {
                throw new IllegalStateException("denied");
            }

            @Override
            public PublicKey getPublicKey(String keyId) {
                throw new IllegalStateException("denied");
            }

            @Override
            public X509Certificate getCaCertificate(String keyId) {
                throw new IllegalStateException("no ca");
            }

            @Override
            public String getSigningAlgorithm(String keyId) {
                throw new IllegalStateException("denied");
            }
        };
        KmsCrypkiSigner signer = new KmsCrypkiSigner(denied, "k", 60);
        String csr = Crypto.generateX509CSR(Crypto.generateRSAPrivateKey(2048),
                "CN=svc,O=Athenz,C=US", null);
        expectThrows(CrypkiException.class, () -> signer.sign(
                X509SignRequest.builder().csrPem(csr).keyId("k").validitySeconds(60).build()));
        expectThrows(CrypkiException.class, () -> signer.getCACertificate("k"));
        KmsClient coded = new KmsClient() {
            @Override
            public byte[] sign(String keyId, byte[] data, String signingAlgorithm) {
                return new byte[0];
            }

            @Override
            public PublicKey getPublicKey(String keyId) {
                return null;
            }

            @Override
            public X509Certificate getCaCertificate(String keyId) {
                throw new CrypkiException(400, "unknown id");
            }

            @Override
            public String getSigningAlgorithm(String keyId) {
                return "SHA256withRSA";
            }
        };
        KmsCrypkiSigner codedSigner = new KmsCrypkiSigner(coded, "k", 60);
        assertEquals(expectThrows(CrypkiException.class, () -> codedSigner.sign(
                X509SignRequest.builder().csrPem(csr).keyId("k").validitySeconds(60).build())).getCode(), 400);
        assertEquals(expectThrows(CrypkiException.class, () -> codedSigner.getCACertificate("k")).getCode(), 400);
    }

    private static X509Certificate selfSignedCa(KeyPair keys, String algorithm) throws Exception {
        X500Name name = new X500Name("CN=Athenz Test CA,O=Athenz,C=US");
        Date notBefore = new Date(System.currentTimeMillis() - 60_000);
        Date notAfter = new Date(System.currentTimeMillis() + 3_600_000);
        ContentSigner signer = new JcaContentSignerBuilder(algorithm).setProvider("BC").build(keys.getPrivate());
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(
                new JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name,
                        keys.getPublic()).build(signer));
    }
}
