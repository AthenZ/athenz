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
package com.yahoo.athenz.auth.util;

import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.util.*;
import java.util.function.Function;

import static com.yahoo.athenz.auth.AuthorityConsts.ATHENZ_PROP_RESTRICTED_OU;
import static org.mockito.Mockito.*;
import static org.testng.Assert.*;

import com.google.common.primitives.Bytes;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPrivateKey;
import org.bouncycastle.jce.spec.ECParameterSpec;
import org.bouncycastle.jce.spec.ECPrivateKeySpec;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1String;
import org.mockito.Mockito;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

public class CryptoTest {

    private final File rsaPrivateKey = new File("./src/test/resources/unit_test_rsa_private.key");
    private final File rsaPkcs8PrivateKey = new File("./src/test/resources/unit_test_rsa_pkcs8_private.key");
    private final File rsaPublicKey = new File("./src/test/resources/rsa_public.key");
    private final File rsaPublicX590Cert = new File("./src/test/resources/rsa_public_x509.cert");
    private final File rsaPublicInvalidKey = new File("./src/test/resources/rsa_public_invalid.key");

    private final File ecPrivateKey = new File("./src/test/resources/unit_test_ec_private.key");
    private final File ecPublicKey = new File("./src/test/resources/ec_public.key");
    private final File ecPublicX509Cert = new File("./src/test/resources/ec_public_x509.cert");
    private final File ecPublicDERUTF8StringX509Cert = new File("./src/test/resources/ec_public_derutf8string_x509.cert");
    private final File ecPublicDERPrintableStringX509Cert = new File("./src/test/resources/ec_public_derprintablestring_x509.cert");
    private final File ecPublicInvalidKey = new File("./src/test/resources/ec_public_invalid.key");
    private final File ecPrivateParamPrime256v1Key = new File("./src/test/resources/unit_test_ec_private_param_prime256v1.key");
    private final File ecPublicParamPrime256v1Key = new File("./src/test/resources/ec_public_param_prime256v1.key");
    private final File ecPrivateParamSecp384r1Key = new File("./src/test/resources/unit_test_ec_private_param_secp384r1.key");
    private final File ecPublicParamSecp384r1Key = new File("./src/test/resources/ec_public_param_secp384r1.key");
    private final File ecPrivateParamsKey = new File("./src/test/resources/unit_test_ec_private_params.key");
    private final File ecPublicParamsKey = new File("./src/test/resources/ec_public_params.key");
    private final File argFile = new File("./src/test/resources/arg_file");
    private final File noFile = new File("./src/test/resources/ec_private_test_not_exist.key");

    private final File privateEncryptedKey = new File("./src/test/resources/unit_test_private_encrypted.key");
    private final String encryptedKeyPassword = "athenz";

    private final String serviceToken = "v=S1;d=coretech;n=storage;t=1234567000;e=123456800;h=localhost";
    private final String serviceRSASignature = "VsUlcNozK4as1FjPbowEE_DFDD8KWpQzphadfbt_TsMoCTLFpYrMzKTu_nHKemJmEi0bbPwj7hRLrIKEFu2VjQ--";
    private final String serviceECSignature = "MEQCIEBnyNCxp5GSeua3K9OenyetmVs4F68VB.Md1JRaU4OXAiBWAxlJLe74ZV4QDqapsD4FJm.MA3mv0FMcq.LEevJa0g--";

    private static final byte[] PERIOD = {46};

    @Test
    public void testSignVerifyRSAKey() {

        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);
        assertNotNull(privateKey);

        String signature = Crypto.sign(serviceToken, privateKey);
        assertEquals(signature, serviceRSASignature);

        PublicKey publicKey = Crypto.loadPublicKey(rsaPublicKey);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, signature));
    }

    @Test
    public void testSignVerifyExtractedRSAKey() {

        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);
        assertNotNull(privateKey);

        String signature = Crypto.sign(serviceToken, privateKey);
        assertEquals(signature, serviceRSASignature);

        PublicKey publicKey = Crypto.extractPublicKey(privateKey);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, signature));
    }

    @Test
    public void testSignVerifyPKCS8RsaKey() {
        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPkcs8PrivateKey);
        assertNotNull(privateKey);

        String signature = Crypto.sign(serviceToken, privateKey);
        assertEquals(signature, serviceRSASignature);

        PublicKey publicKey = Crypto.loadPublicKey(rsaPublicKey);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, signature));
    }

    @Test
    public void testSignVerifyRSAKey_Invalid() {

        PublicKey publicKey = Crypto.loadPublicKey(rsaPublicInvalidKey);
        assertNotNull(publicKey);

        assertFalse(Crypto.verify(serviceToken, publicKey, serviceRSASignature));
    }

    @Test
    public void testSignVerifyRSAKey_X509() {

        PublicKey publicKey = Crypto.loadPublicKey(rsaPublicX590Cert);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, serviceRSASignature));
    }

    @Test
    public void testSignVerifyECKey() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNotNull(privateKey);

        String signature = Crypto.sign(serviceToken, privateKey);

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, signature));
    }

    @Test
    public void testSignVerifyExtractedECKey() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNotNull(privateKey);

        String signature = Crypto.sign(serviceToken, privateKey);

        PublicKey publicKey = Crypto.extractPublicKey(privateKey);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, signature));
    }

    @Test
    public void testExtractPublicKeyECException() {
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNotNull(privateKey);


        System.setProperty(Crypto.ATHENZ_CRYPTO_ALGO_ECDSA, "abcd");
        assertThrows(CryptoException.class, () -> Crypto.extractPublicKey(privateKey));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_ALGO_ECDSA);

        System.setProperty(Crypto.ATHENZ_CRYPTO_KEY_FACTORY_PROVIDER, "C");
        assertThrows(CryptoException.class, () -> Crypto.extractPublicKey(privateKey));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_KEY_FACTORY_PROVIDER);
    }

    @Test
    public void testSignatureProviderException() {
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNotNull(privateKey);

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        assertNotNull(publicKey);

        System.setProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER, "C");
        assertThrows(CryptoException.class, () -> Crypto.sign(serviceToken, privateKey));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER);

        System.setProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER, "C");
        assertThrows(CryptoException.class, () -> Crypto.sign(serviceToken.getBytes(StandardCharsets.UTF_8), privateKey, Crypto.SHA256));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER);

        System.setProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER, "C");
        assertThrows(CryptoException.class, () -> Crypto.verify(serviceToken, publicKey, serviceECSignature));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER);

        System.setProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER, "C");
        assertThrows(CryptoException.class, () -> Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), publicKey, serviceECSignature.getBytes(StandardCharsets.UTF_8), Crypto.SHA256));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER);
    }

    @Test
    public void testExtractPublicKeyRSAException() {

        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);
        assertNotNull(privateKey);

        System.setProperty(Crypto.ATHENZ_CRYPTO_ALGO_RSA, "abcd");
        assertThrows(CryptoException.class, () -> Crypto.extractPublicKey(privateKey));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_ALGO_RSA);

        System.setProperty(Crypto.ATHENZ_CRYPTO_KEY_FACTORY_PROVIDER, "C");
        assertThrows(CryptoException.class, () -> Crypto.extractPublicKey(privateKey));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_KEY_FACTORY_PROVIDER);
    }

    @Test
    public void testExctractPublicKeyDefault() {
        PrivateKey privateKey = mock(PrivateKey.class);
        when(privateKey.getAlgorithm()).thenReturn("TestAlgo");

        assertThrows(CryptoException.class, () -> Crypto.extractPublicKey(privateKey));
    }

    @Test
    public void testSignVerifyECKey_Invalid() {

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicInvalidKey);
        assertNotNull(publicKey);

        boolean result;
        try {
            result = Crypto.verify(serviceToken, publicKey, serviceECSignature);
        } catch (CryptoException ignored) {
            result = false;
        }
        assertFalse(result);
    }

    @Test
    public void testSignVerifyECKey_X509() {

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicX509Cert);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, serviceECSignature));
    }

    @Test
    public void testLoadX509CertificateFile() {

        X509Certificate cert = Crypto.loadX509Certificate(ecPublicX509Cert);
        assertNotNull(cert);

        assertEquals(cert.getSubjectX500Principal().getName(),
                "CN=athenz.syncer,O=My Test Company,L=Sunnyvale,ST=CA,C=US");
    }

    @Test
    public void testLoadX509CertificateString() throws IOException {

        Path path = Paths.get("src/test/resources/valid_cn_x509.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        assertNotNull(cert);

        assertEquals(cert.getSubjectX500Principal().getName(),
                "CN=athenz.syncer,O=My Test Company,L=Sunnyvale,ST=CA,C=US");
    }


    @Test
    public void testLoadX509CertificateInvalid() throws IOException {

        Path path = Paths.get("src/test/resources/invalid_x509.cert");
        String certStr = new String(Files.readAllBytes(path));
        try {
            Crypto.loadX509Certificate(certStr);
            fail();
        } catch (CryptoException ex) {
            assertTrue(true, "Caught expected CryptoException");
        }

        File failX509Cert = new File("./src/test/resources/fail_x509.cert");
        try {
            Crypto.loadX509Certificate(failX509Cert);
            fail();
        } catch (CryptoException e) {
            assertTrue(true, "Caught FileNotFoundException while");
        }
    }

    @Test
    public void testLoadPrivateEncryptedKey() {
        PrivateKey privateKey = Crypto.loadPrivateKey(privateEncryptedKey, encryptedKeyPassword);
        assertNotNull(privateKey);
    }

    @Test
    public void testLoadPrivateEncryptedKeyInvalidPassword() {

        // first try with no password

        try {
            Crypto.loadPrivateKey(privateEncryptedKey, null);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("No password specified"));
        }

        // now let's try with invalid password

        try {
            Crypto.loadPrivateKey(privateEncryptedKey, "InvalidPassword");
            fail();
        } catch (CryptoException ex) {
            assertTrue(true, "Invalid password specified");
        }
    }

    @Test
    public void testLoadPrivateKeyInvalidFile() {
        File temp = new File("test/Invalid/File/path.key");
        assertThrows(CryptoException.class, () -> Crypto.loadPrivateKey(temp, "test"));
    }


    @Test
    public void testSignVerifyECParamPrime256v1Key() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateParamPrime256v1Key);
        assertNotNull(privateKey);

        String signature = Crypto.sign(serviceToken, privateKey);

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicParamPrime256v1Key);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, signature));
    }

    @Test
    public void testSignVerifyECParamsKey() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateParamsKey);
        assertNotNull(privateKey);

        String signature = Crypto.sign(serviceToken, privateKey);

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicParamsKey);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, signature));
    }

    @Test
    public void testSignVerifyECParamsKeyException() {
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateParamsKey);
        assertNotNull(privateKey);

        Crypto.sign(serviceToken, privateKey);

        System.setProperty(Crypto.ATHENZ_CRYPTO_KEY_FACTORY_PROVIDER, "C");
        assertThrows(CryptoException.class, () -> Crypto.loadPublicKey(ecPublicParamsKey));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_KEY_FACTORY_PROVIDER);

        System.setProperty(Crypto.ATHENZ_CRYPTO_ALGO_ECDSA, "TESTAlgo");
        assertThrows(CryptoException.class, () -> Crypto.loadPublicKey(ecPublicParamsKey));
        System.clearProperty(Crypto.ATHENZ_CRYPTO_ALGO_ECDSA);

    }

    @Test
    public void testSignVerifyECParamSecp384r1Key() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateParamSecp384r1Key);
        assertNotNull(privateKey);

        String signature = Crypto.sign(serviceToken, privateKey);

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicParamSecp384r1Key);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken, publicKey, signature));
    }

    @Test
    public void testLoadPublicKeyException() {
        assertThrows(CryptoException.class, () -> Crypto.loadPublicKey(noFile));
    }

    @Test
    public void testSignVerifyECParamMixCurvesFail() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateParamPrime256v1Key);
        assertNotNull(privateKey);

        String signature = Crypto.sign(serviceToken, privateKey);

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicParamSecp384r1Key);
        assertNotNull(publicKey);

        assertFalse(Crypto.verify(serviceToken, publicKey, signature));
    }

    @Test
    public void testSignVerifyECParamKeyOpenssl() {

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicParamPrime256v1Key);
        assertNotNull(publicKey);

        // this test case is from ysecure using openssl

        String plainText = "This is a test of the ysecure public key interface.  This is only a test.";
        String signature = "MEUCIBjTLIhH_Rc3fkRXJ8CvzSqkIwxXqReg7nOe_q1t_C73AiEAky4NAP.CwlYKXlto93f_JTYOQqDpZSJeTYSe80fQ5vY-";

        assertTrue(Crypto.verify(plainText, publicKey, signature));
    }

    @Test
    public void testGetSignatureAlgorithmRSA() {
        try {
            assertEquals(Crypto.getSignatureAlgorithm("RSA"), "SHA256withRSA");
            assertEquals(Crypto.getSignatureAlgorithm("RSA", "SHA256"), "SHA256withRSA");
            assertEquals(Crypto.getSignatureAlgorithm("RSA", "SHA1"), "SHA1withRSA");
        } catch (NoSuchAlgorithmException e) {
            fail();
        }
    }

    @Test
    public void testGetSignatureAlgorithmEC() {
        try {
            assertEquals(Crypto.getSignatureAlgorithm("ECDSA"), "SHA256withECDSA");
            assertEquals(Crypto.getSignatureAlgorithm("ECDSA", "SHA256"), "SHA256withECDSA");
            assertEquals(Crypto.getSignatureAlgorithm("ECDSA", "SHA1"), "SHA1withECDSA");
        } catch (NoSuchAlgorithmException e) {
            fail();
        }
    }

    @Test
    public void testGetSignatureAlgorithmSHA384SHA512() throws NoSuchAlgorithmException {
        assertEquals(Crypto.getSignatureAlgorithm("RSA", "SHA384"), "SHA384withRSA");
        assertEquals(Crypto.getSignatureAlgorithm("RSA", "SHA512"), "SHA512withRSA");
        assertEquals(Crypto.getSignatureAlgorithm("ECDSA", "SHA384"), "SHA384withECDSA");
        assertEquals(Crypto.getSignatureAlgorithm("ECDSA", "SHA512"), "SHA512withECDSA");
        assertEquals(Crypto.getSignatureAlgorithm("EC", "SHA1"), "SHA1withECDSA");
        assertEquals(Crypto.getSignatureAlgorithm("EC", "SHA256"), "SHA256withECDSA");
        assertEquals(Crypto.getSignatureAlgorithm("EC", "SHA384"), "SHA384withECDSA");
        assertEquals(Crypto.getSignatureAlgorithm("EC", "SHA512"), "SHA512withECDSA");
    }

    @Test
    public void testGetSignatureAlgorithmNullDigest() {
        try {
            Crypto.getSignatureAlgorithm("RSA", null);
            fail();
        } catch (NoSuchAlgorithmException ignored) {
        }
        try {
            Crypto.getSignatureAlgorithm("EC", null);
            fail();
        } catch (NoSuchAlgorithmException ignored) {
        }
    }

    @Test
    public void testIsECDSAJwsAlgorithm() {
        assertTrue(Crypto.isECDSAJwsAlgorithm("ES256"));
        assertTrue(Crypto.isECDSAJwsAlgorithm("ES384"));
        assertTrue(Crypto.isECDSAJwsAlgorithm("ES512"));
        assertFalse(Crypto.isECDSAJwsAlgorithm("RS256"));
        assertFalse(Crypto.isECDSAJwsAlgorithm("es384"));
        assertFalse(Crypto.isECDSAJwsAlgorithm(null));
    }

    @Test
    public void testGetRSAJwsAlgorithm() {
        assertEquals(Crypto.getRSAJwsAlgorithm(512), "RS256");
        assertEquals(Crypto.getRSAJwsAlgorithm(2047), "RS256");
        assertEquals(Crypto.getRSAJwsAlgorithm(2048), "RS256");
        assertEquals(Crypto.getRSAJwsAlgorithm(3071), "RS256");
        assertEquals(Crypto.getRSAJwsAlgorithm(3072), "RS384");
        assertEquals(Crypto.getRSAJwsAlgorithm(4095), "RS384");
        assertEquals(Crypto.getRSAJwsAlgorithm(4096), "RS512");
        assertEquals(Crypto.getRSAJwsAlgorithm(8192), "RS512");
    }

    @Test
    public void testGetRSAJwkAlgorithm() {

        // rs256 mode - every key is published as RS256

        assertEquals(Crypto.getRSAJwkAlgorithm(2048, true), "RS256");
        assertEquals(Crypto.getRSAJwkAlgorithm(3072, true), "RS256");
        assertEquals(Crypto.getRSAJwkAlgorithm(4096, true), "RS256");

        // key size mode - keys signing above RS256 are published without an alg

        assertEquals(Crypto.getRSAJwkAlgorithm(2048, false), "RS256");
        assertNull(Crypto.getRSAJwkAlgorithm(3072, false));
        assertNull(Crypto.getRSAJwkAlgorithm(4096, false));
    }

    @Test
    public void testGetECJwsAlgorithm() {
        assertEquals(Crypto.getECJwsAlgorithm("P-256"), "ES256");
        assertEquals(Crypto.getECJwsAlgorithm("P-384"), "ES384");
        assertEquals(Crypto.getECJwsAlgorithm("P-521"), "ES512");
        assertNull(Crypto.getECJwsAlgorithm("secp256k1"));
        assertNull(Crypto.getECJwsAlgorithm(null));
    }

    @Test
    public void testGetECCoordinateBytes() {

        byte[] bytes = Crypto.getECCoordinateBytes(BigInteger.ONE, 66, true);
        assertEquals(bytes.length, 66);
        assertEquals(bytes[65], 1);
        assertEquals(bytes[0], 0);

        // non-rfc mode keeps the existing encoding

        assertEquals(Crypto.getECCoordinateBytes(BigInteger.ONE, 66, false), BigInteger.ONE.toByteArray());

        // values already at the full size are not changed

        BigInteger full = BigInteger.ONE.shiftLeft(8 * 32 - 1);
        assertEquals(Crypto.getECCoordinateBytes(full, 32, true).length, 32);
    }

    @DataProvider(name = "jwsKeyAlgorithms")
    public static Object[][] jwsKeyAlgorithms() {
        return new Object[][] {
                { "EC", "secp256r1", "ES256" },
                { "EC", "secp384r1", "ES384" },
                { "EC", "secp521r1", "ES512" },
                { "RSA", "3072", "RS384" },
                { "RSA", "4096", "RS512" },
                { "RSA", "3072", "RS256" },
        };
    }

    @Test(dataProvider = "jwsKeyAlgorithms")
    public void testValidateJWSDocumentAlgorithms(final String keyType, final String keyParam,
            final String algorithm) throws Exception {

        KeyPairGenerator generator = KeyPairGenerator.getInstance(keyType);
        if ("EC".equals(keyType)) {
            generator.initialize(new ECGenParameterSpec(keyParam));
        } else {
            generator.initialize(Integer.parseInt(keyParam));
        }
        KeyPair keyPair = generator.generateKeyPair();
        Function<String, PublicKey> keyGetter = kid -> "kid-1".equals(kid) ? keyPair.getPublic() : null;

        final Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        final String protectedHeader = "{\"kid\":\"kid-1\",\"alg\":\"" + algorithm + "\"}";
        final byte[] encodedHeader = encoder.encode(protectedHeader.getBytes(StandardCharsets.UTF_8));
        final byte[] encodedPayload = encoder.encode("{\"domainName\":\"athenz\"}".getBytes(StandardCharsets.UTF_8));
        final byte[] signedData = Bytes.concat(encodedHeader, PERIOD, encodedPayload);

        final String digest = Crypto.getDigestAlgorithm(algorithm);
        final byte[] signature = Crypto.sign(signedData, keyPair.getPrivate(), digest);
        assertTrue(Crypto.validateJWSDocument(new String(encodedHeader), new String(encodedPayload),
                new String(encoder.encode(signature)), keyGetter));

        // signing with sha-256 must not validate against a header with a stronger digest

        if (!Crypto.SHA256.equals(digest)) {
            final byte[] sha256Signature = Crypto.sign(signedData, keyPair.getPrivate(), Crypto.SHA256);
            assertFalse(Crypto.validateJWSDocument(new String(encodedHeader), new String(encodedPayload),
                    new String(encoder.encode(sha256Signature)), keyGetter));
        }

        // ec signatures must survive the der -> p1363 -> der round trip

        if (Crypto.isECDSAJwsAlgorithm(algorithm)) {
            final byte[] p1363 = Crypto.convertSignatureFromDERToP1363Format(signature, digest);
            assertEquals(p1363.length, 2 * Crypto.getSignatureExpectedSize(digest));
            final byte[] der = Crypto.convertSignatureFromP1363ToDERFormat(p1363, digest);
            assertTrue(Crypto.verify(signedData, keyPair.getPublic(), der, digest));
        }
    }

    @Test
    public void testGetSignatureAlgorithmUnknown() {

        try {
            assertEquals(Crypto.getSignatureAlgorithm("DSA", "SHA256"), "SHA256withDSA");
            fail();
        } catch (Exception ex) {
            assertTrue(ex instanceof NoSuchAlgorithmException, ex.getMessage());
        }
        try {
            assertEquals(Crypto.getSignatureAlgorithm("RSA", "SHA555"), "SHA555withRSA");
            fail();
        } catch (Exception ex) {
            assertTrue(ex instanceof NoSuchAlgorithmException, ex.getMessage());
        }
        try {
            assertEquals(Crypto.getSignatureAlgorithm("ECDSA", "SHA999"), "SHA999withECDSA");
            fail();
        } catch (Exception ex) {
            assertTrue(ex instanceof NoSuchAlgorithmException, ex.getMessage());
        }
    }

    @Test
    public void testGetPKCS10CertRequest() throws IOException {

        Path path = Paths.get("src/test/resources/valid.csr");
        String certStr = new String(Files.readAllBytes(path));

        PKCS10CertificationRequest req = Crypto.getPKCS10CertRequest(certStr);
        assertNotNull(req);
        assertEquals(req.getSubject().toString(), "C=US,ST=CA,L=Sunnyvale,O=My Test Company,CN=athenz.syncer");

        Crypto.extractX509CSRPublicKey(req);
    }

    @Test
    public void testGetPKCS10CertRequestInvalid() throws IOException {

        // first try with empty values

        try {
            Crypto.getPKCS10CertRequest(null);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("CSR is null"));
        }

        try {
            Crypto.getPKCS10CertRequest("");
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("CSR is null"));
        }

        // now let's try with invalid csr

        Path path = Paths.get("src/test/resources/invalid.csr");
        String certStr = new String(Files.readAllBytes(path));

        try {
            Crypto.getPKCS10CertRequest(certStr);
            fail();
        } catch (CryptoException ex) {
            assertTrue(true, "Caught expected crypto exception");
        }
    }

    @Test
    public void testGenerateX509Certificate() throws IOException {

        Path path = Paths.get("src/test/resources/valid.csr");
        String certStr = new String(Files.readAllBytes(path));

        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(certStr);
        X509Certificate caCertificate = Crypto.loadX509Certificate(ecPublicX509Cert);
        PrivateKey caPrivateKey = Crypto.loadPrivateKey(privateEncryptedKey, encryptedKeyPassword);

        X509Certificate cert = Crypto.generateX509Certificate(certReq, caPrivateKey,
                caCertificate, 600, false);
        assertNotNull(cert);
        assertEquals(cert.getIssuerX500Principal().getName(),
                "CN=athenz.syncer,O=My Test Company,L=Sunnyvale,ST=CA,C=US");

        Date notAfter = cert.getNotAfter();
        long diff = notAfter.getTime() - System.currentTimeMillis();
        assertTrue(diff <= 600 * 60 * 1000); // convert minutes to milliseconds
    }

    @Test
    public void testGenerateX509CertificateAltNames() throws IOException {

        Path path = Paths.get("src/test/resources/csr_altnames.csr");
        String certStr = new String(Files.readAllBytes(path));

        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(certStr);
        X509Certificate caCertificate = Crypto.loadX509Certificate(ecPublicX509Cert);
        PrivateKey caPrivateKey = Crypto.loadPrivateKey(privateEncryptedKey, encryptedKeyPassword);

        X509Certificate cert = Crypto.generateX509Certificate(certReq, caPrivateKey,
                caCertificate, 600, true);
        assertNotNull(cert);
    }

    @Test
    public void testGenerateX509CertificateReqPrivateKey() throws IOException {

        Path path = Paths.get("src/test/resources/valid.csr");
        String certStr = new String(Files.readAllBytes(path));

        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(certStr);
        X509Certificate caCertificate = Crypto.loadX509Certificate(ecPublicX509Cert);
        PrivateKey caPrivateKey = Crypto.loadPrivateKey(rsaPrivateKey);

        X509Certificate cert = Crypto.generateX509Certificate(certReq, caPrivateKey,
                caCertificate, 600, false);
        assertNotNull(cert);
        assertEquals(cert.getIssuerX500Principal().getName(),
                "CN=athenz.syncer,O=My Test Company,L=Sunnyvale,ST=CA,C=US");
    }

    @Test
    public void testGenerateX509CertificateWithoutAuthorityKeyIdentifier() throws IOException {
        System.setProperty(Crypto.ATHENZ_CRYPTO_AUTHORITY_KEY_IDENTIFIER, "false");

        Path path = Paths.get("src/test/resources/valid.csr");
        String certStr = new String(Files.readAllBytes(path));

        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(certStr);
        X509Certificate caCertificate = Crypto.loadX509Certificate(ecPublicX509Cert);
        PrivateKey caPrivateKey = Crypto.loadPrivateKey(privateEncryptedKey, encryptedKeyPassword);

        X509Certificate cert = Crypto.generateX509Certificate(certReq, caPrivateKey,
                caCertificate, 600, false);
        assertNotNull(cert);
        assertEquals(cert.getIssuerX500Principal().getName(),
                "CN=athenz.syncer,O=My Test Company,L=Sunnyvale,ST=CA,C=US");
    }

    @Test
    public void testGenerateX509CertificateIssuerEncodingDERUTF8String() throws Exception {
        Path path = Paths.get("src/test/resources/valid.csr");
        String certStr = new String(Files.readAllBytes(path));

        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(certStr);
        // The Subject of the ecPublicDERUTF8StringX509Cert is encoded using DERUTF8String
        X509Certificate caCertificate = Crypto.loadX509Certificate(ecPublicDERUTF8StringX509Cert);
        PrivateKey caPrivateKey = Crypto.loadPrivateKey(privateEncryptedKey, encryptedKeyPassword);

        X509Certificate cert = Crypto.generateX509Certificate(certReq, caPrivateKey,
                caCertificate, 600, false);
        assertNotNull(cert);
        assertEquals(cert.getIssuerX500Principal().getName(),
                "CN=DERUTF8StringCertificate,O=My Test Company,L=Sunnyvale,ST=CA,C=US");
        try {
            ASN1InputStream caInputStream = new ASN1InputStream(caCertificate.getEncoded());
            X500Name caSubject = Certificate.getInstance(caInputStream.readObject()).getSubject();
            RDN[] caSubjectRdns = caSubject.getRDNs();

            ASN1InputStream cert1InputStream = new ASN1InputStream(cert.getEncoded());
            X500Name certIssuer = Certificate.getInstance(cert1InputStream.readObject()).getIssuer();
            RDN[] certIssuerRdns = certIssuer.getRDNs();

            for (int i = 0; i < caSubjectRdns.length; i++) {
                ASN1Primitive caRdnPrimitive = caSubjectRdns[i].getFirst().getValue().toASN1Primitive();
                ASN1Primitive certRdnPrimitive = certIssuerRdns[i].getFirst().getValue().toASN1Primitive();
                ASN1String caAsn1String = (ASN1String) caRdnPrimitive;
                ASN1String certAsn1String = (ASN1String) certRdnPrimitive;
                assertEquals(certAsn1String.getString(), caAsn1String.getString(), "RDN values do not match");
                assertEquals(certAsn1String.getClass().getName(), caAsn1String.getClass().getName(), "RDN encoding types do not match");
                if (certIssuerRdns[i].getFirst().getType() == BCStyle.C) {
                    assertEquals(certAsn1String.getClass().getName(), "org.bouncycastle.asn1.DERPrintableString", "Country encoding type is not DERPrintableString");
                } else {
                    assertEquals(certAsn1String.getClass().getName(), "org.bouncycastle.asn1.DERUTF8String", "RDN encoding type is not DERUTF8String");
                }
            }
        } catch (Exception e) {
            fail();
        }
    }

    @Test
    public void testGenerateX509CertificateIssuerEncodingDERPrintableString() throws Exception {
        Path path = Paths.get("src/test/resources/valid.csr");
        String certStr = new String(Files.readAllBytes(path));

        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(certStr);
        // The Subject of the ecPublicDERPrintableStringX509Cert is encoded using DERPrintableString
        X509Certificate caCertificate = Crypto.loadX509Certificate(ecPublicDERPrintableStringX509Cert);
        PrivateKey caPrivateKey = Crypto.loadPrivateKey(privateEncryptedKey, encryptedKeyPassword);

        X509Certificate cert = Crypto.generateX509Certificate(certReq, caPrivateKey,
                caCertificate, 600, false);
        assertNotNull(cert);
        assertEquals(cert.getIssuerX500Principal().getName(),
                "CN=DERPrintableStringCertificate,O=My Test Company,L=Sunnyvale,ST=CA,C=US");
        try {
            ASN1InputStream caInputStream = new ASN1InputStream(caCertificate.getEncoded());
            X500Name caSubject = Certificate.getInstance(caInputStream.readObject()).getSubject();
            RDN[] caSubjectRdns = caSubject.getRDNs();

            ASN1InputStream cert1InputStream = new ASN1InputStream(cert.getEncoded());
            X500Name certIssuer = Certificate.getInstance(cert1InputStream.readObject()).getIssuer();
            RDN[] certIssuerRdns = certIssuer.getRDNs();

            for (int i = 0; i < caSubjectRdns.length; i++) {
                ASN1Primitive caRdnPrimitive = caSubjectRdns[i].getFirst().getValue().toASN1Primitive();
                ASN1Primitive certRdnPrimitive = certIssuerRdns[i].getFirst().getValue().toASN1Primitive();
                ASN1String caAsn1String = (ASN1String) caRdnPrimitive;
                ASN1String certAsn1String = (ASN1String) certRdnPrimitive;
                assertEquals(certAsn1String.getString(), caAsn1String.getString(), "RDN values do not match");
                assertEquals(certAsn1String.getClass().getName(), caAsn1String.getClass().getName(), "RDN encoding types do not match");
                assertEquals(certAsn1String.getClass().getName(), "org.bouncycastle.asn1.DERPrintableString", "RDN encoding type is not DERUTF8String");
            }
        } catch (Exception e) {
            fail();
        }
    }

    @Test
    public void testGenerateX509CertificateInvalid() throws IOException {

        Path path = Paths.get("src/test/resources/valid.csr");
        String certStr = new String(Files.readAllBytes(path));

        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(certStr);
        PrivateKey caPrivateKey = Crypto.loadPrivateKey(rsaPrivateKey);

        try {
            Crypto.generateX509Certificate(certReq, caPrivateKey, (X500Name) null, 600, true);
            fail();
        } catch (CryptoException ex) {
            assertTrue(true, "Caught excepted exception");
        }
    }

    @Test
    public void testX509CertificateToPem() {
        X509Certificate cert = Crypto.loadX509Certificate(ecPublicX509Cert);
        String pem = Crypto.convertToPEMFormat(cert);
        assertNotNull(pem);
        assertTrue(pem.contains("BEGIN CERTIFICATE"), pem);
        assertTrue(pem.contains("END CERTIFICATE"), pem);
    }

    @Test
    public void testLoadReaderPrivateKey() {
        try (java.io.FileReader fileReader = new java.io.FileReader(rsaPrivateKey)) {
            PrivateKey privateKey = Crypto.loadPrivateKey(fileReader);
            assertNotNull(privateKey);
        } catch (IOException e) {
            fail();
        }
    }

    @Test
    public void testEncodedFile() {
        String encoded = Crypto.encodedFile(argFile);
        assertNotNull(encoded);
    }

    @Test
    public void testEncodedFileNotFound() {
        try {
            File file = new File("src/test/resources/not-found-file");
            Crypto.encodedFile(file);
            fail();
        } catch (Exception ignored) {
        }
    }

    @Test
    public void testEncodedFileStream() {
        try (FileInputStream in = new FileInputStream(argFile)) {
            String encoded = Crypto.encodedFile(in);
            assertNotNull(encoded);

            String decoded = Crypto.ybase64DecodeString(encoded);
            assertEquals(decoded, "check");
        } catch (Exception e) {
            fail();
        }
    }

    @Test
    public void testSHA256() {
        byte[] checkByte = Crypto.sha256("check");
        assertNotNull(checkByte);
    }

    @DataProvider
    public Object[][] x500Principal() {
        return new Object[][]{
                {"CN=athenzcompany.com,O=foo", false},
                {"CDDN=athenzcompany.com", true},
        };
    }

    @Test(dataProvider = "x500Principal")
    public void testGenerateX509CSRKeyTypeRSA(String x500Principal, boolean badRequest) {
        PublicKey publicKey = Crypto.loadPublicKey(rsaPublicKey);
        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);
        String certRequest = null;
        GeneralName otherName1 = new GeneralName(GeneralName.otherName, new DERIA5String("role1"));
        GeneralName otherName2 = new GeneralName(GeneralName.otherName, new DERIA5String("role2"));
        GeneralName[] sanArray = new GeneralName[]{otherName1, otherName2};
        try {
            certRequest = Crypto.generateX509CSR(privateKey, publicKey, x500Principal, sanArray);
        } catch (Exception e) {
            if (!badRequest) {
                fail("Should not have failed to create csr");
            }
        }
        if (!badRequest) {
            //Now validate the csr
            Crypto.getPKCS10CertRequest(certRequest);
        }
    }

    @Test(dataProvider = "x500Principal")
    public void testGenerateX509CSRKeyTypeECDSA(String x500Principal, boolean badRequest) {
        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String certRequest = null;
        GeneralName otherName1 = new GeneralName(GeneralName.otherName, new DERIA5String("role1"));
        GeneralName otherName2 = new GeneralName(GeneralName.otherName, new DERIA5String("role2"));
        GeneralName[] sanArray = new GeneralName[]{otherName1, otherName2};
        try {
            certRequest = Crypto.generateX509CSR(privateKey, publicKey, x500Principal, sanArray);
        } catch (Exception e) {
            if (!badRequest) {
                fail("Should not have failed to create csr");
            }
        }
        if (!badRequest) {
            //Now validate the csr
            Crypto.getPKCS10CertRequest(certRequest);
        }
    }

    @Test(dataProvider = "x500Principal")
    public void testX509CSRrequestWithPrivateKeyOnly(String x500Principal, boolean badRequest) {
        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);
        String certRequest = null;
        GeneralName otherName1 = new GeneralName(GeneralName.otherName, new DERIA5String("role1"));
        GeneralName otherName2 = new GeneralName(GeneralName.otherName, new DERIA5String("role2"));
        GeneralName[] sanArray = new GeneralName[]{otherName1, otherName2};
        try {
            certRequest = Crypto.generateX509CSR(privateKey, x500Principal, sanArray);
        } catch (Exception e) {
            if (!badRequest) {
                fail("Should not have failed to create csr");
            }
        }
        if (!badRequest) {
            //Now validate the csr
            Crypto.getPKCS10CertRequest(certRequest);
        }
    }

    @Test
    public void testExtractX509CertCommonName() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            assertEquals(Crypto.extractX509CertCommonName(cert), "athenz.syncer");
        }
    }

    @Test
    public void testExtractX509CertIssuerCommonName() throws Exception {
        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            assertEquals(Crypto.extractX509CertIssuerCommonName(cert), "athenz.syncer");
        }
    }

    @Test
    public void testExtractX509DNCommonName() {
        assertEquals(Crypto.extractX509DNCommonName("CN=athenz.api"), "athenz.api");
        assertEquals(Crypto.extractX509DNCommonName("CN=athenz.api,O=Athenz,C=US"), "athenz.api");
        assertEquals(Crypto.extractX509DNCommonName("OU=Testing,CN=my.service,O=Athenz"), "my.service");
    }

    @Test
    public void testExtractX509DNCommonNameNullAndEmpty() {
        assertNull(Crypto.extractX509DNCommonName(null));
        assertNull(Crypto.extractX509DNCommonName(""));
    }

    @Test
    public void testExtractX509DNCommonNameNoCN() {
        assertNull(Crypto.extractX509DNCommonName("O=Athenz,C=US"));
    }

    @Test
    public void testExtractX509DNCommonNameMultipleCN() {
        assertThrows(CryptoException.class,
                () -> Crypto.extractX509DNCommonName("CN=first,CN=second,O=Athenz"));
    }

    @Test
    public void testIsRestrictedCertificateNotSet() throws Exception {
        GlobStringsMatcher globStringsMatcher = new GlobStringsMatcher(ATHENZ_PROP_RESTRICTED_OU);

        try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_1.pem")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
            assertFalse(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
        }
    }

    @Test
    public void testIsRestrictedCertificateSuffix() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_4.pem")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
            assertTrue(Crypto.isRestrictedCertificate(cert, null));
        }
    }

    @Test
    public void testIsRestrictedCertificateNullArguments() throws Exception {
        System.setProperty("athenz.crypto.restricted_ou", "other.ou");
        GlobStringsMatcher globStringsMatcher = new GlobStringsMatcher(ATHENZ_PROP_RESTRICTED_OU);

        try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_1.pem")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
            // If one of the arguments is null return true (assume restricted cert)
            assertTrue(Crypto.isRestrictedCertificate(cert, null));
            assertTrue(Crypto.isRestrictedCertificate(null, globStringsMatcher));
            assertTrue(Crypto.isRestrictedCertificate(null, null));

            // Both arguments set
            assertFalse(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
        }
    }

    @Test
    public void testIsRestrictedCertificate() throws Exception {
        System.setProperty("athenz.crypto.restricted_ou", "restricted.ou.1");
        GlobStringsMatcher globStringsMatcher = new GlobStringsMatcher(ATHENZ_PROP_RESTRICTED_OU);
        try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_1.pem")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
            assertTrue(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
        } finally {
            System.clearProperty("athenz.crypto.restricted_ou");
        }
    }

    @Test
    public void testIsRestrictedCertificatePartial() throws Exception {
        System.setProperty("athenz.crypto.restricted_ou", "restricted.ou*");
        GlobStringsMatcher globStringsMatcher = new GlobStringsMatcher(ATHENZ_PROP_RESTRICTED_OU);
        try {
            // First three should match
            try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_1.pem")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
                assertTrue(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
            }
            try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_2.pem")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
                assertTrue(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
            }
            try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_3.pem")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
                assertTrue(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
            }
            // This one's OU doesn't match the pattern (regular_ou)
            try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/regular_ou.pem")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
                assertFalse(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
            }
        } finally {
            System.clearProperty("athenz.crypto.restricted_ou");
        }
    }

    @Test
    public void testIsRestrictedCertificateMultipleValues() throws Exception {
        System.setProperty("athenz.crypto.restricted_ou", "restricted.ou.1, regular.ou");
        GlobStringsMatcher globStringsMatcher = new GlobStringsMatcher(ATHENZ_PROP_RESTRICTED_OU);

        try {
            // restricted_ou_1 should match
            try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_1.pem")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
                assertTrue(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
            }
            // The others that begin with "restricted_ou" shouldn't
            try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_2.pem")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
                assertFalse(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
            }
            try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/restricted_ou_3.pem")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
                assertFalse(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
            }
            // regular_ou should match
            try (InputStream inStream = new FileInputStream("src/test/resources/ou_tests/regular_ou.pem")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
                assertTrue(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
            }
        } finally {
            System.clearProperty("athenz.crypto.restricted_ou");
        }
    }

    @Test
    public void testIsRestrictedCertificateNotMatched() throws Exception {
        System.setProperty("athenz.crypto.restricted_ou", "other.ou");
        GlobStringsMatcher globStringsMatcher = new GlobStringsMatcher(ATHENZ_PROP_RESTRICTED_OU);

        try (InputStream inStream = new FileInputStream("src/test/resources/valid_email_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);
            assertFalse(Crypto.isRestrictedCertificate(cert, globStringsMatcher));
        } finally {
            System.clearProperty("athenz.crypto.restricted_ou");
        }
    }

    @Test
    public void testExtractX509CertOField() throws Exception {
        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            assertEquals(Crypto.extractX509CertSubjectOField(cert), "My Test Company");
        }
    }

    @Test
    public void testExtractX509CertOUField() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            assertNull(Crypto.extractX509CertSubjectOUField(cert));
        }

        try (InputStream inStream = new FileInputStream("src/test/resources/valid_email_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            assertEquals(Crypto.extractX509CertSubjectOUField(cert), "Testing Domain");
        }
    }

    @Test
    public void testExtractX509CertIpAddressesNull() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> ips = Crypto.extractX509CertIPAddresses(cert);
            assertTrue(ips.isEmpty());
        }

        try (InputStream inStream = new FileInputStream("src/test/resources/x509_altnames_noip.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> ips = Crypto.extractX509CertIPAddresses(cert);
            assertTrue(ips.isEmpty());
        }
    }

    @Test
    public void testExtractX509CertIpAddressesSingle() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/x509_altnames_singleip.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> ips = Crypto.extractX509CertIPAddresses(cert);
            assertEquals(ips.size(), 1);
            assertEquals(ips.get(0), "10.11.12.13");
        }
    }

    @Test
    public void testExtractX509CertPublicKey() throws Exception {
        try (InputStream inStream = new FileInputStream("src/test/resources/x509_altnames_singleip.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            Crypto.extractX509CertPublicKey(cert);
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        X509Certificate x509Certificate = Mockito.mock(X509Certificate.class);
        when(x509Certificate.getPublicKey()).thenReturn(null);
        assertNull(Crypto.extractX509CertPublicKey(x509Certificate));
    }

    @Test
    public void testExtractX509CertIpAddressesDouble() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/x509_altnames_doubleip.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> ips = Crypto.extractX509CertIPAddresses(cert);
            assertEquals(ips.size(), 2);
            assertEquals(ips.get(0), "10.11.12.13");
            assertEquals(ips.get(1), "10.11.12.14");
        }
    }

    @Test
    public void testExtractX509CertURIsNull() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> uris = Crypto.extractX509CertURIs(cert);
            assertTrue(uris.isEmpty());

            // no spiffe uri - returning null
            assertNull(Crypto.extractX509CertSpiffeUri(cert));
        }

        try (InputStream inStream = new FileInputStream("src/test/resources/x509_altnames_noip.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> uris = Crypto.extractX509CertURIs(cert);
            assertTrue(uris.isEmpty());

            // no spiffe uri - returning null
            assertNull(Crypto.extractX509CertSpiffeUri(cert));
        }
    }

    @Test
    public void testExtractX509CertURIsNullSingle() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/x509_altnames_singleuri.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> uris = Crypto.extractX509CertURIs(cert);
            assertEquals(uris.size(), 1);
            assertEquals(uris.get(0), "spiffe://athenz/domain1/service1");

            // single spiffe uri - successfully validated
            assertEquals(Crypto.extractX509CertSpiffeUri(cert), "spiffe://athenz/domain1/service1");
        }
    }

    @Test
    public void testExtractX509CertURIsNullDouble() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/x509_altnames_doubleuri.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> uris = Crypto.extractX509CertURIs(cert);
            assertEquals(uris.size(), 2);
            assertEquals(uris.get(0), "spiffe://athenz/domain1/service1");
            assertEquals(uris.get(1), "spiffe://athenz/domain1/service2");

            // multiple spiffe uri - invalid - returning null
            assertNull(Crypto.extractX509CertSpiffeUri(cert));
        }
    }

    @Test
    public void testExtractX509CertSpifeeURINull() throws Exception {

        try (InputStream inStream = new FileInputStream("src/test/resources/role_cert_principal_uri_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> uris = Crypto.extractX509CertURIs(cert);
            assertEquals(uris.size(), 2);
            assertEquals(uris.get(0), "athenz://instanceid/sys.auth.zts/id001");
            assertEquals(uris.get(1), "athenz://principal/athenz.production");

            // valid uris - but not spiffe - returning null
            assertNull(Crypto.extractX509CertSpiffeUri(cert));
        }
    }

    @Test
    public void testExtractX509CSRFields() throws IOException {

        Path path = Paths.get("src/test/resources/valid.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq1 = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq1);
        PKCS10CertificationRequest certReq = Mockito.spy(certReq1);
        assertNotNull(certReq);
        assertEquals(Crypto.extractX509CSRCommonName(certReq), "athenz.syncer");
        assertEquals(Crypto.extractX509CSRSubjectOField(certReq), "My Test Company");
        assertNull(Crypto.extractX509CSRSubjectOUField(certReq));
        assertNull(Crypto.extractX509CSREmail(certReq));
    }

    @Test
    public void testExtractX509CSRFieldsWithRfc822() throws IOException {

        Path path = Paths.get("src/test/resources/valid_email.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);

        assertEquals(Crypto.extractX509CSRCommonName(certReq), "sports:role.readers");
        assertEquals(Crypto.extractX509CSREmail(certReq), "sports.scores@aws.yahoo.cloud");
    }

    @Test
    public void testExtractX509CSRFieldsWithRfc822s() throws IOException {

        Path path = Paths.get("src/test/resources/valid_emails.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);

        assertEquals(Crypto.extractX509CSRCommonName(certReq), "athenz.production");
        List<String> emails = Crypto.extractX509CSREmails(certReq);
        assertEquals(emails.size(), 2);
        assertEquals(emails.get(0), "sports.scores@aws.yahoo.cloud");
        assertEquals(emails.get(1), "nhl.scores@aws.yahoo.cloud");
    }

    @Test
    public void testExtractX509CSRDnsNames() throws IOException {
        Path path = Paths.get("src/test/resources/valid_emails.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);

        List<String> dnsNames = new LinkedList<>();
        dnsNames.add("production.athenz.ostk.athenz.cloud");
        dnsNames.add("1001.instanceid.athenz.ostk.athenz.cloud");
        assertEquals(Crypto.extractX509CSRDnsNames(certReq), dnsNames);
    }

    @Test
    public void testExtractX509CSRFieldsURINull() throws IOException {

        Path path = Paths.get("src/test/resources/valid_email.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);

        List<String> uris = Crypto.extractX509CSRURIs(certReq);
        assertEquals(uris.size(), 0);
    }

    @Test
    public void testExtractX509CSRFieldsURISingle() throws IOException {

        Path path = Paths.get("src/test/resources/valid_single_uri.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);

        List<String> uris = Crypto.extractX509CSRURIs(certReq);
        assertEquals(uris.size(), 1);
        assertEquals(uris.get(0), "spiffe://athenz/domain1/service1");
    }

    @Test
    public void testExtractX509CSRFieldsURIDouble() throws IOException {

        Path path = Paths.get("src/test/resources/valid_multiple_uri.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);

        List<String> uris = Crypto.extractX509CSRURIs(certReq);
        assertEquals(uris.size(), 2);
        assertEquals(uris.get(0), "spiffe://athenz/domain1/service1");
        assertEquals(uris.get(1), "spiffe://athenz/domain1/service2");
    }

    @Test
    public void testExtractX509CSRFieldsWithOU() throws IOException {

        Path path = Paths.get("src/test/resources/multiple_ips.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);

        assertEquals(Crypto.extractX509CSRSubjectOUField(certReq), "Testing Domain");
    }

    @Test
    public void testExtractX509IPAddressesNoAddresses() throws IOException {

        Path path = Paths.get("src/test/resources/valid.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);
        List<String> ips = Crypto.extractX509CSRIPAddresses(certReq);
        assertTrue(ips.isEmpty());
    }

    @Test
    public void testExtractX509IPAddressesMultipleAddresses() throws IOException {

        Path path = Paths.get("src/test/resources/multiple_ips.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);

        List<String> ips = Crypto.extractX509CSRIPAddresses(certReq);
        assertEquals(ips.size(), 2);
        assertEquals(ips.get(0), "10.11.12.13");
        assertEquals(ips.get(1), "10.11.12.14");
    }

    @Test
    public void testGenerateRSAPrivateKey() {
        PrivateKey pkey = Crypto.generateRSAPrivateKey(1024);
        assertNotNull(pkey);
    }

    @Test
    public void testGenerateECPrivateKey() {
        PrivateKey pkey = Crypto.generateECPrivateKey("secp256r1");
        assertNotNull(pkey);
        assertEquals(pkey.getAlgorithm(), "EC");

        pkey = Crypto.generateECPrivateKey("secp384r1");
        assertNotNull(pkey);
        assertEquals(pkey.getAlgorithm(), "EC");
    }

    @Test
    public void testGenerateECPrivateKeyInvalidCurve() {
        try {
            Crypto.generateECPrivateKey("invalid-curve-name");
            fail();
        } catch (CryptoException ex) {
            assertNotNull(ex.getMessage());
        }
    }

    @Test
    public void testGenerateECPrivateKeyInvalidProvider() {
        System.setProperty(Crypto.ATHENZ_CRYPTO_KEY_FACTORY_PROVIDER, "C");
        try {
            Crypto.generateECPrivateKey("secp256r1");
            fail();
        } catch (CryptoException ex) {
            assertNotNull(ex.getMessage());
        } finally {
            System.clearProperty(Crypto.ATHENZ_CRYPTO_KEY_FACTORY_PROVIDER);
        }
    }

    @Test
    public void testExtractX509CertDnsNmaes() throws Exception {
        try (InputStream inStream = new FileInputStream("src/test/resources/x509_altnames_singleip.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> dnsNames = Crypto.extractX509CertDnsNames(cert);
            assertEquals(dnsNames.get(0), "production.athenz.ostk.athenz.cloud");
            assertEquals(dnsNames.get(1), "1001.instanceid.athenz.ostk.athenz.cloud");
        }
    }

    @Test
    public void testExtractX509CSRSubjectField() throws IOException {
        Path path = Paths.get("src/test/resources/valid.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq1 = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq1);
        PKCS10CertificationRequest certReq = Mockito.spy(certReq1);
        assertNotNull(certReq);
        assertEquals(Crypto.extractX509CSRCommonName(certReq), "athenz.syncer");
        assertEquals(Crypto.extractX509CSRSubjectOField(certReq), "My Test Company");
        assertNull(Crypto.extractX509CSRSubjectOUField(certReq));
        assertNull(Crypto.extractX509CSREmail(certReq));
    }

    @Test
    public void testLoadPrivateKeyPem() throws IOException {
        Path path = Paths.get("./src/test/resources/unit_test_private_encrypted.key");
        String keyStr = new String(Files.readAllBytes(path));
        assertThrows(CryptoException.class, () -> Crypto.loadPrivateKey(keyStr, "testPWD"));
    }

    @Test
    public void testExtractX509CSRSubjectFieldNull() {
        PKCS10CertificationRequest certReq = mock(PKCS10CertificationRequest.class);
        when(certReq.getSubject()).thenReturn(null);
        assertNull(Crypto.extractX509CSRSubjectField(certReq, null));

        X500Name x500Name = mock(X500Name.class);
        when(certReq.getSubject()).thenReturn(x500Name);
        RDN[] rdns = new RDN[2];
        when(x500Name.getRDNs(null)).thenReturn(rdns);
        assertThrows(CryptoException.class, () -> Crypto.extractX509CSRSubjectField(certReq, null));
    }

    @Test
    public void testHmacSign() {
        assertNotNull(Crypto.hmac("testMessage", "testSharedSecret"));
    }

    @Test
    public void testYBase64EncodeString() {
        assertNotNull(Crypto.ybase64EncodeString("testString"));
    }

    @Test
    public void testLoadX509Certificates() {

        X509Certificate[] certs = Crypto.loadX509Certificates("src/test/resources/x509_certs_comments.pem");
        assertEquals(certs.length, 3);

        certs = Crypto.loadX509Certificates("src/test/resources/x509_certs_no_comments.pem");
        assertEquals(certs.length, 3);

        // invalid file

        try {
            Crypto.loadX509Certificates("src/test/resources/not_present_certs");
            fail();
        } catch (CryptoException ignored) {
        }

        // invalid cert

        try {
            Crypto.loadX509Certificates("src/test/resources/invalid_x509.cert");
            fail();
        } catch (CryptoException ignored) {
        }

        // no cert

        try {
            Crypto.loadX509Certificates("src/test/resources/ec_public.key");
            fail();
        } catch (CryptoException ignored) {
        }
    }

    @Test
    public void testX509CertificatesToPEM() throws IOException {

        X509Certificate[] certs1 = Crypto.loadX509Certificates("src/test/resources/x509_certs_comments.pem");
        final String certs1PEM = Crypto.x509CertificatesToPEM(certs1);
        assertNotNull(certs1PEM);

        X509Certificate[] certs2 = Crypto.loadX509Certificates("src/test/resources/x509_certs_no_comments.pem");
        final String certs2PEM = Crypto.x509CertificatesToPEM(certs2);
        assertNotNull(certs2PEM);

        assertEquals(certs1PEM, certs2PEM);

        File caFile = new File("src/test/resources/x509_certs_no_comments.pem");
        byte[] data = Files.readAllBytes(Paths.get(caFile.toURI()));
        assertEquals(certs1PEM, new String(data));
    }

    @Test
    public void testSignVerifyByteArrayECKey() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNotNull(privateKey);

        byte[] signature = Crypto.sign(serviceToken.getBytes(StandardCharsets.UTF_8), privateKey, Crypto.SHA256);
        assertNotNull(signature);

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), publicKey, signature, Crypto.SHA256));

        // using rsa key we should get failure

        publicKey = Crypto.loadPublicKey(rsaPublicKey);
        assertNotNull(publicKey);

        assertFalse(Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), publicKey, signature, Crypto.SHA256));
    }

    @Test
    public void testSignVerifyByteArrayECKeyP1363Format() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNotNull(privateKey);

        byte[] derSignature = Crypto.sign(serviceToken.getBytes(StandardCharsets.UTF_8), privateKey, Crypto.SHA256);
        assertNotNull(derSignature);
        byte[] p1363Signature = Crypto.convertSignatureFromDERToP1363Format(derSignature, Crypto.SHA256);
        assertNotNull(p1363Signature);

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        assertNotNull(publicKey);

        try {
            Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), publicKey, p1363Signature, Crypto.SHA256);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("SignatureException"));
        }

        // verify original signature still works

        assertTrue(Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), publicKey, derSignature, Crypto.SHA256));

        // verify invalid digest algorithm is handled accordingly

        try {
            Crypto.convertSignatureFromDERToP1363Format(derSignature, "SHA1");
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("unknown signature size"));
        }
    }

    @Test
    public void testConvertSignatureFromP1363ToDERFormat() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNotNull(privateKey);

        byte[] derSignature = Crypto.sign(serviceToken.getBytes(StandardCharsets.UTF_8), privateKey, Crypto.SHA256);
        assertNotNull(derSignature);
        byte[] p1363Signature = Crypto.convertSignatureFromDERToP1363Format(derSignature, Crypto.SHA256);
        assertNotNull(p1363Signature);
        byte[] testDerSignature = Crypto.convertSignatureFromP1363ToDERFormat(p1363Signature, Crypto.SHA256);
        assertEquals(derSignature, testDerSignature);

        try {
            Crypto.convertSignatureFromP1363ToDERFormat(p1363Signature, "SHA1");
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("unknown signature size"));
        }
    }

    @Test
    public void testNullSignatureValidation() throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {

        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = keyPairGenerator.generateKeyPair();

        byte[] derSignature = Crypto.sign(serviceToken.getBytes(StandardCharsets.UTF_8), keyPair.getPrivate(), Crypto.SHA256);
        assertNotNull(derSignature);
        byte[] p1363Signature = Crypto.convertSignatureFromDERToP1363Format(derSignature, Crypto.SHA256);
        assertNotNull(p1363Signature);

        byte[] testDerSignature = Crypto.convertSignatureFromP1363ToDERFormat(p1363Signature, Crypto.SHA256);
        assertTrue(Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), keyPair.getPublic(),
                testDerSignature, Crypto.SHA256));

        // now null out the p1363 signature

        Arrays.fill(p1363Signature, (byte) 0);
        testDerSignature = Crypto.convertSignatureFromP1363ToDERFormat(p1363Signature, Crypto.SHA256);
        assertFalse(Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), keyPair.getPublic(),
                testDerSignature, Crypto.SHA256));

        // reset the provider to the jdk one since we default to bc

        System.setProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER, "SunEC");
        assertFalse(Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), keyPair.getPublic(),
                testDerSignature, Crypto.SHA256));

        System.clearProperty(Crypto.ATHENZ_CRYPTO_SIGNATURE_PROVIDER);
    }

    @Test
    public void testConvertSignatureFromP1363ToDERFormatInvalidSize() {
        try {
            Crypto.convertSignatureFromP1363ToDERFormat("test".getBytes(StandardCharsets.UTF_8), Crypto.SHA256);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("invalid signature size"));
        }
    }

    @Test
    public void testConvertSignatureFromDERToP1363FormatInvalidData() {
        try {
            Crypto.convertSignatureFromDERToP1363Format("test".getBytes(StandardCharsets.UTF_8), Crypto.SHA256);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("failed to construct asn1 sequence"));
        }

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNotNull(privateKey);

        byte[] derSignature = Crypto.sign(serviceToken.getBytes(StandardCharsets.UTF_8), privateKey, Crypto.SHA256);
        assertNotNull(derSignature);
        // make the signature invalid
        for (int i = 0; i < derSignature.length / 2; i++) {
            derSignature[i] = 1;
        }
        try {
            Crypto.convertSignatureFromDERToP1363Format(derSignature, Crypto.SHA256);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("failed to construct asn1 sequence"));
        }
    }

    @Test
    public void testSignVerifyByteArrayRSAKey() {

        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);
        assertNotNull(privateKey);

        byte[] signature = Crypto.sign(serviceToken.getBytes(StandardCharsets.UTF_8), privateKey, Crypto.SHA256);
        assertNotNull(signature);

        PublicKey publicKey = Crypto.loadPublicKey(rsaPublicKey);
        assertNotNull(publicKey);

        assertTrue(Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), publicKey, signature, Crypto.SHA256));

        // using ec key we should get failure

        publicKey = Crypto.loadPublicKey(ecPublicKey);
        assertNotNull(publicKey);

        try {
            Crypto.verify(serviceToken.getBytes(StandardCharsets.UTF_8), publicKey, signature, Crypto.SHA256);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("SignatureException"));
        }
    }

    @Test
    public void testGetDigestAlgorithm() {
        assertEquals(Crypto.getDigestAlgorithm("ES256"), Crypto.SHA256);
        assertEquals(Crypto.getDigestAlgorithm("RS256"), Crypto.SHA256);
        assertEquals(Crypto.getDigestAlgorithm("ES384"), Crypto.SHA384);
        assertEquals(Crypto.getDigestAlgorithm("RS384"), Crypto.SHA384);
        assertEquals(Crypto.getDigestAlgorithm("ES512"), Crypto.SHA512);
        assertEquals(Crypto.getDigestAlgorithm("RS512"), Crypto.SHA512);
        assertNull(Crypto.getDigestAlgorithm("SHA1"));
        assertNull(Crypto.getDigestAlgorithm("MD5"));
    }

    @Test
    public void testValidateJWSDocument() {
        // valid support
        assertTrue(validateJWSDocumentWithKeys("rsa-0", "RS256", rsaPrivateKey));
        assertTrue(validateJWSDocumentWithKeys("ec-0", "ES256", ecPrivateKey));
        // invalid keys
        assertFalse(validateJWSDocumentWithKeys("0", "RS256", rsaPrivateKey));
        // invalid algorithm
        assertFalse(validateJWSDocumentWithKeys("rsa-0", "RS512", rsaPrivateKey));
    }

    private boolean validateJWSDocumentWithKeys(final String kid, final String algorithm, File privateKeyFile) {

        Map<String, PublicKey> keyMap = new HashMap<>();
        keyMap.put("rsa-0", Crypto.loadPublicKey(rsaPublicKey));
        keyMap.put("ec-0", Crypto.loadPublicKey(ecPublicKey));
        Function<String, PublicKey> keyGetter = keyMap::get;

        final Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        final String protectedHeader = "{\"kid\":\"" + kid + "\",\"alg\":\"" + algorithm + "\"}";
        final byte[] encodedHeader = encoder.encode(protectedHeader.getBytes(StandardCharsets.UTF_8));

        final String payload = "{\"domainName\":\"athenz\"}";
        final byte[] encodedPayload = encoder.encode(payload.getBytes(StandardCharsets.UTF_8));

        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);

        final byte[] signature = encoder.encode(Crypto.sign(
                Bytes.concat(encodedHeader, PERIOD, encodedPayload), privateKey, Crypto.SHA256));
        return Crypto.validateJWSDocument(new String(encodedHeader), new String(encodedPayload),
                new String(signature), keyGetter);
    }

    @Test
    public void validateJWSDocumentMissingKid() {

        Function<String, PublicKey> keyGetter = (String keyId) -> null;
        final Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        final String protectedHeader = "{\"alg\":\"ES256\"}";
        final byte[] encodedHeader = encoder.encode(protectedHeader.getBytes(StandardCharsets.UTF_8));

        final String payload = "{\"domainName\":\"athenz\"}";
        final byte[] encodedPayload = encoder.encode(payload.getBytes(StandardCharsets.UTF_8));

        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);

        final byte[] signature = encoder.encode(Crypto.sign(
                Bytes.concat(encodedHeader, PERIOD, encodedPayload), privateKey, Crypto.SHA256));
        assertFalse(Crypto.validateJWSDocument(new String(encodedHeader), new String(encodedPayload),
                new String(signature), keyGetter));
    }

    @Test
    public void validateJWSDocumentInvalidHeader() {

        Function<String, PublicKey> keyGetter = (String keyId) -> null;
        final Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        final String protectedHeader = "{\"alg\":\"ES256\"}";
        final byte[] encodedHeader = encoder.encode(protectedHeader.getBytes(StandardCharsets.UTF_8));

        final String payload = "{\"domainName\":\"athenz\"}";
        final byte[] encodedPayload = encoder.encode(payload.getBytes(StandardCharsets.UTF_8));

        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);

        final byte[] signature = encoder.encode(Crypto.sign(
                Bytes.concat(encodedHeader, PERIOD, encodedPayload), privateKey, Crypto.SHA256));
        assertFalse(Crypto.validateJWSDocument("invalid-header", new String(encodedPayload),
                new String(signature), keyGetter));
    }

    @Test
    public void testValidateJWSDocumentInvalidSignature() {

        Map<String, PublicKey> keyMap = new HashMap<>();
        keyMap.put("rsa-0", Crypto.loadPublicKey(rsaPublicKey));
        keyMap.put("ec-0", Crypto.loadPublicKey(ecPublicKey));
        Function<String, PublicKey> keyGetter = keyMap::get;

        final Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        final String protectedHeader = "{\"kid\":\"ec-0\",\"alg\":\"ES256\"}";
        final byte[] encodedHeader = encoder.encode(protectedHeader.getBytes(StandardCharsets.UTF_8));

        final String payload = "{\"domainName\":\"athenz\"}";
        final byte[] encodedPayload = encoder.encode(payload.getBytes(StandardCharsets.UTF_8));

        assertFalse(Crypto.validateJWSDocument(new String(encodedHeader), new String(encodedPayload),
                "invalid-signature", keyGetter));
    }

    @Test
    public void testValidateJWSDocumentInvalidPublicKey() {

        // we're going to return different public key for id
        Map<String, PublicKey> keyMap = new HashMap<>();
        keyMap.put("rsa-0", Crypto.loadPublicKey(ecPublicKey));
        keyMap.put("ec-0", Crypto.loadPublicKey(rsaPublicKey));
        Function<String, PublicKey> keyGetter = keyMap::get;

        final Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        final String protectedHeader = "{\"kid\":\"ec-0\",\"alg\":\"ES256\"}";
        final byte[] encodedHeader = encoder.encode(protectedHeader.getBytes(StandardCharsets.UTF_8));

        final String payload = "{\"domainName\":\"athenz\"}";
        final byte[] encodedPayload = encoder.encode(payload.getBytes(StandardCharsets.UTF_8));

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        final byte[] signature = encoder.encode(Crypto.sign(
                Bytes.concat(encodedHeader, PERIOD, encodedPayload), privateKey, Crypto.SHA256));
        assertFalse(Crypto.validateJWSDocument(new String(encodedHeader), new String(encodedPayload),
                new String(signature), keyGetter));
    }

    /**
     * Unit tests from the Apache codec library correspoding to
     * toIntegerBytes function
     * https://github.com/apache/commons-codec/blob/master/src/test/java/org/apache/commons/codec/binary/Base64Test.java
     */
    @Test
    public void testToIntegerBytes1() {
        final Base64.Encoder encoder = Base64.getEncoder();

        final String encodedInt1 = "li7dzDacuo67Jg7mtqEm2TRuOMU=";
        final BigInteger bigInt1 = new BigInteger("85739377120809420210425962799" + "0318636601332086981");

        assertEquals(new String(encoder.encode(Crypto.toIntegerBytes(bigInt1, true))), encodedInt1);
    }

    @Test
    public void testToIntegerBytes2() {
        final Base64.Encoder encoder = Base64.getEncoder();

        final String encodedInt2 = "9B5ypLY9pMOmtxCeTDHgwdNFeGs=";
        final BigInteger bigInt2 = new BigInteger("13936727572861167254666467268" + "91466679477132949611");

        assertEquals(new String(encoder.encode(Crypto.toIntegerBytes(bigInt2, true))), encodedInt2);
    }

    @Test
    public void testToIntegerBytes3() {
        final Base64.Encoder encoder = Base64.getEncoder();

        final String encodedInt3 = "FKIhdgaG5LGKiEtF1vHy4f3y700zaD6QwDS3IrNVGzNp2"
                + "rY+1LFWTK6D44AyiC1n8uWz1itkYMZF0/aKDK0Yjg==";
        final BigInteger bigInt3 = new BigInteger(
                "10806548154093873461951748545" + "1196989136416448805819079363524309897749044958112417136240557"
                        + "4495062430572478766856090958495998158114332651671116876320938126");

        assertEquals(new String(encoder.encode(Crypto.toIntegerBytes(bigInt3, true))), encodedInt3);
    }

    @Test
    public void testToIntegerBytes4() {
        final Base64.Encoder encoder = Base64.getEncoder();

        final String encodedInt4 = "ctA8YGxrtngg/zKVvqEOefnwmViFztcnPBYPlJsvh6yKI"
                + "4iDm68fnp4Mi3RrJ6bZAygFrUIQLxLjV+OJtgJAEto0xAs+Mehuq1DkSFEpP3o"
                + "DzCTOsrOiS1DwQe4oIb7zVk/9l7aPtJMHW0LVlMdwZNFNNJoqMcT2ZfCPrfvYv" + "Q0=";
        final BigInteger bigInt4 = new BigInteger(
                "80624726256040348115552042320" + "6968135001872753709424419772586693950232350200555646471175944"
                        + "519297087885987040810778908507262272892702303774422853675597"
                        + "748008534040890923814202286633163248086055216976551456088015"
                        + "338880713818192088877057717530169381044092839402438015097654"
                        + "53542091716518238707344493641683483917");

        assertEquals(new String(encoder.encode(Crypto.toIntegerBytes(bigInt4, true))), encodedInt4);
    }

    @Test
    public void testGetSignatureExpectedSize() {
        assertEquals(Crypto.getSignatureExpectedSize("SHA256"), 32);
        assertEquals(Crypto.getSignatureExpectedSize("SHA384"), 48);
        assertEquals(Crypto.getSignatureExpectedSize("SHA512"), 66);
        assertEquals(Crypto.getSignatureExpectedSize("SHA1"), 0);
    }

    @Test
    public void testSafeCopyByteArray() {
        byte[] src = "data".getBytes(StandardCharsets.UTF_8);
        byte[] dest = new byte[6];
        Crypto.safeCopyByteArray(src, dest, 0, 6);
        assertEquals(dest[0], (byte) 0);
        assertEquals(dest[1], (byte) 0);
        assertEquals(dest[2], (byte) 'd');
        assertEquals(dest[3], (byte) 'a');
        assertEquals(dest[4], (byte) 't');
        assertEquals(dest[5], (byte) 'a');

        byte[] src1 = "part1".getBytes(StandardCharsets.UTF_8);
        byte[] src2 = "part2".getBytes(StandardCharsets.UTF_8);
        dest = new byte[10];
        Crypto.safeCopyByteArray(src1, dest, 0, 5);
        Crypto.safeCopyByteArray(src2, dest, 5, 5);
        assertEquals(new String(dest), "part1part2");
    }

    @Test
    public void testSignVerifyByteArrayECKeyP1363FormatConversions() {

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNotNull(privateKey);

        for (int i = 0; i < 10000; i++) {
            String serviceToken = Integer.toString(i);
            byte[] derSignature = Crypto.sign(serviceToken.getBytes(StandardCharsets.UTF_8), privateKey, Crypto.SHA256);
            assertNotNull(derSignature);
            byte[] p1363Signature = Crypto.convertSignatureFromDERToP1363Format(derSignature, Crypto.SHA256);
            assertNotNull(p1363Signature);

            byte[] testDerSignature = Crypto.convertSignatureFromP1363ToDERFormat(p1363Signature, Crypto.SHA256);
            assertEquals(derSignature, testDerSignature);
        }
    }

    @Test
    public void testExtractIssuerDn() throws IOException {
        Path path = Paths.get("src/test/resources/x509_ca_certificate.pem");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        String issuerDN = "CN=athenz.syncer,OU=athenz.syncer,O=My Test Company,L=Sunnyvale,ST=CA,C=US";
        assertEquals(Crypto.extractIssuerDn(cert), issuerDN);

        String caBundlePath = "src/test/resources/x509_ca_certificate_chain.pem";
        Set<String> issuerDNSet = new HashSet<>();
        issuerDNSet.add("CN=athenz.syncer,OU=athenz.syncer,O=My Test Company,L=Sunnyvale,ST=CA,C=US");
        issuerDNSet.add("CN=athenz.syncer,OU=athenz.syncer,O=My Test Company,L=New York,ST=NY,C=US");

        assertEquals(Crypto.extractIssuerDn(caBundlePath), issuerDNSet);

        caBundlePath = "";
        issuerDNSet = new HashSet<>();
        assertEquals(Crypto.extractIssuerDn(caBundlePath), issuerDNSet);

        caBundlePath = null;
        issuerDNSet = new HashSet<>();
        assertEquals(Crypto.extractIssuerDn(caBundlePath), issuerDNSet);
    }

    @Test
    public void testUtf8DEREncodedIssuer() {
        assertEquals(Crypto.utf8DEREncodedIssuer("C=US,CN=athenz.syncer").toString(), "CN=athenz.syncer,C=US");
    }

    @Test
    public void testEncryptDecrypt() {

        final String algorithm = "AES/GCM/NoPadding";
        final char[] password = "this-is-our-test-password-for-encryption".toCharArray();

        SecretKey secretKey = Crypto.generateAESSecretKey(password, Crypto.PBKDF2_SHA256_ALGO, 65536, 256);

        byte[] ivBytes = new byte[16];
        new SecureRandom().nextBytes(ivBytes);
        IvParameterSpec iv = new IvParameterSpec(ivBytes);

        String plainText = "this is our test plain text";
        String cipherText = Crypto.encrypt(algorithm, plainText, secretKey, iv);
        assertNotNull(cipherText);

        String decryptedText = Crypto.decrypt(algorithm, cipherText, secretKey, iv);
        assertEquals(decryptedText, plainText);

        // with different iv we should get back failure

        byte[] ivBytes2 = new byte[16];
        new SecureRandom().nextBytes(ivBytes2);
        IvParameterSpec iv2 = new IvParameterSpec(ivBytes2);
        try {
            Crypto.decrypt(algorithm, cipherText, secretKey, iv2);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("mac check in GCM failed"));
        }

        // unknown algorithms should return appropriate exceptions

        try {
            Crypto.encrypt("AES/Unknown", plainText, secretKey, iv);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Invalid transformation format:AES/Unknown"));
        }
    }

    @Test
    public void testEncryptDecryptWithIV() {

        final String algorithm = "AES/GCM/NoPadding";
        final char[] password = "this-is-our-test-password-for-encryption".toCharArray();

        SecretKey secretKey = Crypto.generateAESSecretKey(password, Crypto.PBKDF2_SHA256_ALGO, 65536, 256);

        String plainText = "this is our test plain text";
        String cipherText = Crypto.encryptWithIVIncluded(algorithm, plainText, secretKey, 16);
        assertNotNull(cipherText);

        byte[] decryptedText = Crypto.decryptWithIVIncluded(algorithm, cipherText, secretKey, 16);
        assertEquals(plainText.getBytes(StandardCharsets.UTF_8), decryptedText);

        // unknown algorithms should return appropriate exceptions

        try {
            Crypto.encryptWithIVIncluded("AES/Unknown", plainText, secretKey, 16);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Invalid transformation format:AES/Unknown"));
        }

        try {
            Crypto.decryptWithIVIncluded("AES/Unknown", cipherText, secretKey, 16);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Invalid transformation format:AES/Unknown"));
        }
    }

    @Test
    public void testEncryptDecryptWithIVWithoutSalt() {

        final String algorithm = "AES/GCM/NoPadding";
        final char[] password = "this-is-our-test-password-for-encryption".toCharArray();

        SecretKey secretKey1 = Crypto.generateAESSecretKey(password, 32);

        String plainText = "this is our test plain text";
        String cipherText = Crypto.encryptWithIVIncluded(algorithm, plainText, secretKey1, 16);
        assertNotNull(cipherText);

        byte[] decryptedText = Crypto.decryptWithIVIncluded(algorithm, cipherText, secretKey1, 16);
        assertEquals(plainText.getBytes(StandardCharsets.UTF_8), decryptedText);

        // now generate another key and verify with the second key

        SecretKey secretKey2 = Crypto.generateAESSecretKey(password, 32);
        decryptedText = Crypto.decryptWithIVIncluded(algorithm, cipherText, secretKey2, 16);
        assertEquals(plainText.getBytes(StandardCharsets.UTF_8), decryptedText);

        // verify with invalid key size the values don't match

        SecretKey secretKey3 = Crypto.generateAESSecretKey(password, 16);
        try {
            Crypto.decryptWithIVIncluded(algorithm, cipherText, secretKey3, 16);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("mac check in GCM failed"));
        }

        // with different password, we should get the same failure

        SecretKey secretKey4 = Crypto.generateAESSecretKey("this is a different test password".toCharArray(), 32);
        try {
            Crypto.decryptWithIVIncluded(algorithm, cipherText, secretKey4, 16);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("mac check in GCM failed"));
        }
    }

    @Test
    public void testInvalidAESSecretKey() {
        try {
            Crypto.generateAESSecretKey(null, 32);
            fail();
        } catch (CryptoException ex) {
            if (ex.getMessage() != null) {
                assertTrue(ex.getMessage().contains("\"array\" is null"));
            }
        }
    }

    @Test
    public void testValidatePKCS7SignatureFailure() {
        try {
            PublicKey publicKey = Crypto.loadPublicKey(rsaPublicKey);
            String signature = Base64.getEncoder().encodeToString("signature".getBytes(StandardCharsets.UTF_8));
            Crypto.validatePKCS7Signature("data", signature, publicKey);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("org.bouncycastle.cms.CMSException/IOException reading content"));
        }
    }

    @Test
    public void testGenerateAESSecretKeyInvalidAlgo() {
        final char[] password = "this-is-our-test-password-for-encryption".toCharArray();
        try {
            Crypto.generateAESSecretKey(password, "AES/Unknown", 65536, 256);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("AES/Unknown SecretKeyFactory not available"));
        }
    }

    @Test
    public void testRandomSalt() {
        String salt1 = Crypto.randomSalt();
        assertNotNull(salt1);
        assertFalse(salt1.isEmpty());

        // verify it's a valid hex string
        for (char c : salt1.toCharArray()) {
            assertTrue("0123456789abcdef".indexOf(c) >= 0 || "0123456789ABCDEF".indexOf(c) >= 0);
        }

        // two calls should produce different values (probabilistically)
        String salt2 = Crypto.randomSalt();
        assertNotEquals(salt1, salt2);
    }

    @Test
    public void testExtractX509CertIssueTime() throws Exception {
        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            long issueTime = Crypto.extractX509CertIssueTime(cert);
            assertTrue(issueTime > 0);
            assertEquals(issueTime, cert.getNotBefore().getTime() / 1000);
        }
    }

    @Test
    public void testExtractX509CertEmails() throws Exception {

        // cert with a single email SAN
        try (InputStream inStream = new FileInputStream("src/test/resources/valid_email_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> emails = Crypto.extractX509CertEmails(cert);
            assertEquals(emails.size(), 1);
            assertEquals(emails.get(0), "athens.zts@aws.athenz.cloud");
        }

        // cert with multiple email SANs
        try (InputStream inStream = new FileInputStream("src/test/resources/multiple_email_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> emails = Crypto.extractX509CertEmails(cert);
            assertEquals(emails.size(), 2);
            assertEquals(emails.get(0), "athenz.syncer@zts.athenz.cloud");
            assertEquals(emails.get(1), "athenz.syncer2@zts.athenz.cloud");
        }

        // cert with no email SANs
        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> emails = Crypto.extractX509CertEmails(cert);
            assertTrue(emails.isEmpty());
        }
    }

    @Test
    public void testSHA256ByteArray() {
        byte[] input = "hello world".getBytes(StandardCharsets.UTF_8);
        byte[] hash1 = Crypto.sha256(input);
        assertNotNull(hash1);
        assertEquals(hash1.length, 32);

        // deterministic: same input yields same hash
        byte[] hash2 = Crypto.sha256(input);
        assertEquals(hash1, hash2);

        // different input yields different hash
        byte[] hash3 = Crypto.sha256("different".getBytes(StandardCharsets.UTF_8));
        assertNotEquals(hash1, hash3);
    }

    @Test
    public void testSHA256String() {
        byte[] hash = Crypto.sha256("test");
        assertNotNull(hash);
        assertEquals(hash.length, 32);

        // same string produces same hash
        assertEquals(Crypto.sha256("test"), hash);
    }

    @Test
    public void testHmacDeterministic() {
        String sig1 = Crypto.hmac("message", "secret");
        String sig2 = Crypto.hmac("message", "secret");
        assertEquals(sig1, sig2);

        // different message produces different signature
        String sig3 = Crypto.hmac("other-message", "secret");
        assertNotEquals(sig1, sig3);

        // different secret produces different signature
        String sig4 = Crypto.hmac("message", "other-secret");
        assertNotEquals(sig1, sig4);
    }

    @Test
    public void testYBase64RoundTrip() {
        String original = "hello world!";
        byte[] originalBytes = original.getBytes(StandardCharsets.UTF_8);

        String encoded = Crypto.ybase64(originalBytes);
        assertNotNull(encoded);
        assertFalse(encoded.isEmpty());

        byte[] decoded = Crypto.ybase64Decode(encoded);
        assertEquals(decoded, originalBytes);

        String decodedStr = Crypto.ybase64DecodeString(encoded);
        assertEquals(decodedStr, original);
    }

    @Test
    public void testYBase64EncodeDecodeString() {
        String input = "test-string-with-special-chars!@#$%";
        String encoded = Crypto.ybase64EncodeString(input);
        assertNotNull(encoded);

        String decoded = Crypto.ybase64DecodeString(encoded);
        assertEquals(decoded, input);
    }

    @Test
    public void testParseJWSProtectedHeader() {
        // valid base64url-encoded JSON header
        String header = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"RS256\",\"kid\":\"key1\"}".getBytes(StandardCharsets.UTF_8));
        Map<String, String> parsed = Crypto.parseJWSProtectedHeader(header);
        assertNotNull(parsed);
        assertEquals(parsed.get("alg"), "RS256");
        assertEquals(parsed.get("kid"), "key1");
    }

    @Test
    public void testParseJWSProtectedHeaderInvalid() {
        // not valid base64
        assertNull(Crypto.parseJWSProtectedHeader("not-valid!!!"));

        // valid base64 but not JSON
        String notJson = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("not-json".getBytes(StandardCharsets.UTF_8));
        assertNull(Crypto.parseJWSProtectedHeader(notJson));
    }

    @Test
    public void testConvertToPEMFormatPrivateKey() {
        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);
        String pem = Crypto.convertToPEMFormat(privateKey);
        assertNotNull(pem);
        assertTrue(pem.contains("-----BEGIN RSA PRIVATE KEY-----"));
        assertTrue(pem.contains("-----END RSA PRIVATE KEY-----"));
    }

    @Test
    public void testConvertToPEMFormatPublicKey() {
        PublicKey publicKey = Crypto.loadPublicKey(rsaPublicKey);
        String pem = Crypto.convertToPEMFormat(publicKey);
        assertNotNull(pem);
        assertTrue(pem.contains("-----BEGIN PUBLIC KEY-----"));
        assertTrue(pem.contains("-----END PUBLIC KEY-----"));
    }

    @Test
    public void testLoadX509CertificateFromReader() throws Exception {
        Path path = Paths.get("src/test/resources/valid_cn_x509.cert");
        String pemContent = new String(Files.readAllBytes(path));

        try (StringReader reader = new StringReader(pemContent)) {
            X509Certificate cert = Crypto.loadX509Certificate(reader);
            assertNotNull(cert);
            assertEquals(Crypto.extractX509CertCommonName(cert), "athenz.syncer");
        }
    }

    @Test
    public void testLoadX509CertificateFromString() throws Exception {
        Path path = Paths.get("src/test/resources/valid_cn_x509.cert");
        String pemContent = new String(Files.readAllBytes(path));

        X509Certificate cert = Crypto.loadX509Certificate(pemContent);
        assertNotNull(cert);
        assertEquals(Crypto.extractX509CertCommonName(cert), "athenz.syncer");
    }

    @Test
    public void testLoadX509CertificateFromReaderInvalid() {
        try (StringReader reader = new StringReader("invalid-pem-content")) {
            X509Certificate cert = Crypto.loadX509Certificate(reader);
            assertNull(cert);
        }
    }

    @Test
    public void testExtractX500DnFieldOUAndO() {
        assertEquals(Crypto.extractX500DnField("CN=athenz.api,OU=Engineering,O=Athenz", BCStyle.OU), "Engineering");
        assertEquals(Crypto.extractX500DnField("CN=athenz.api,OU=Engineering,O=Athenz", BCStyle.O), "Athenz");
        assertEquals(Crypto.extractX500DnField("CN=athenz.api,OU=Engineering,O=Athenz,C=US", BCStyle.C), "US");
    }

    @Test
    public void testExtractX500DnFieldNullAndEmpty() {
        assertNull(Crypto.extractX500DnField(null, BCStyle.CN));
        assertNull(Crypto.extractX500DnField("", BCStyle.CN));
    }

    @Test
    public void testExtractX500DnFieldNotPresent() {
        assertNull(Crypto.extractX500DnField("CN=athenz.api,O=Athenz", BCStyle.OU));
    }

    @Test
    public void testExtractX500DnFieldMultipleValues() {
        assertThrows(CryptoException.class,
                () -> Crypto.extractX500DnField("OU=first,OU=second,CN=test", BCStyle.OU));
    }

    @Test
    public void testExtractX509CertDnsNamesEmpty() throws Exception {
        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            List<String> dnsNames = Crypto.extractX509CertDnsNames(cert);
            assertTrue(dnsNames.isEmpty());
        }
    }

    @Test
    public void testSignWithDefaultDigest() {
        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);
        PublicKey publicKey = Crypto.loadPublicKey(rsaPublicKey);

        // sign(message, key) uses SHA256 by default
        String signature = Crypto.sign(serviceToken, privateKey);
        assertNotNull(signature);

        // should verify with explicit SHA256
        assertTrue(Crypto.verify(serviceToken, publicKey, signature, Crypto.SHA256));
    }

    @Test
    public void testSignVerifyWithSHA1() {
        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);
        PublicKey publicKey = Crypto.loadPublicKey(rsaPublicKey);

        String signature = Crypto.sign(serviceToken, privateKey, Crypto.SHA1);
        assertNotNull(signature);
        assertTrue(Crypto.verify(serviceToken, publicKey, signature, Crypto.SHA1));

        // SHA1 signature should not verify as SHA256
        assertFalse(Crypto.verify(serviceToken, publicKey, signature, Crypto.SHA256));
    }

    @Test
    public void testExtractX509CertSubjectFieldMultipleValues() {
        // a subject with multiple values for the same field must be rejected
        assertThrows(CryptoException.class,
                () -> Crypto.extractX509DNCommonName("CN=first,CN=second,O=Athenz"));
    }

    @Test
    public void testExtractX509DNCommonNameExceedingRfc5280Limit() {
        // the common name is 65 characters long, exceeding the RFC 5280 ub-common-name
        // limit of 64. we must still be able to extract it from a peer's subject DN string
        final String longCn = "mediaplatform.gcp.prod.monetization.prebid-early-auction-close-cd";
        assertEquals(longCn.length(), 65);
        final String dn = "CN=" + longCn + ",O=My Test Company";

        assertEquals(Crypto.extractX509DNCommonName(dn), longCn);
        assertEquals(Crypto.extractX500DnField(dn, BCStyle.O), "My Test Company");
    }

    @Test
    public void testExtractX509CertCommonNameExceedingRfc5280Limit() throws Exception {
        // the common name is 65 characters long, exceeding the RFC 5280 ub-common-name
        // limit of 64. we must still be able to extract it from a peer certificate since
        // we read the subject directly from the encoded certificate structure rather than
        // re-parsing the DN string form through the length-enforcing BouncyCastle style
        try (InputStream inStream = new FileInputStream("src/test/resources/long_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            assertEquals(Crypto.extractX509CertCommonName(cert),
                    "mediaplatform.gcp.prod.monetization.prebid-early-auction-close-cd");
            assertEquals(Crypto.extractX509CertSubjectField(cert, BCStyle.O), "My Test Company");
        }
    }

    @Test
    public void testExtractX509CertIssuerDnField() throws Exception {
        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            assertEquals(Crypto.extractX509CertIssuerDnField(cert, BCStyle.CN), "athenz.syncer");
            assertEquals(Crypto.extractX509CertIssuerDnField(cert, BCStyle.O), "My Test Company");
        }
    }

    @Test
    public void testExtractX509CSREmailNoEmails() throws IOException {
        Path path = Paths.get("src/test/resources/valid.csr");
        String csr = new String(Files.readAllBytes(path));
        PKCS10CertificationRequest certReq = Crypto.getPKCS10CertRequest(csr);
        assertNotNull(certReq);

        assertNull(Crypto.extractX509CSREmail(certReq));
        assertTrue(Crypto.extractX509CSREmails(certReq).isEmpty());
    }

    @Test
    public void testExtractX509CertSANFieldCertParsingException() throws Exception {
        X509Certificate cert = mock(X509Certificate.class);
        when(cert.getSubjectAlternativeNames())
                .thenThrow(new java.security.cert.CertificateParsingException("test"));

        List<String> dnsNames = Crypto.extractX509CertDnsNames(cert);
        assertTrue(dnsNames.isEmpty());

        List<String> emails = Crypto.extractX509CertEmails(cert);
        assertTrue(emails.isEmpty());

        List<String> uris = Crypto.extractX509CertURIs(cert);
        assertTrue(uris.isEmpty());

        List<String> ips = Crypto.extractX509CertIPAddresses(cert);
        assertTrue(ips.isEmpty());
    }

    @Test
    public void testExtractX509CertSpiffeUriNoSpiffe() throws Exception {
        // cert with non-spiffe URIs only
        try (InputStream inStream = new FileInputStream("src/test/resources/role_cert_principal_uri_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            assertNull(Crypto.extractX509CertSpiffeUri(cert));
        }
    }

    @Test
    public void testExtractIssuerDnSingleCert() throws Exception {
        try (InputStream inStream = new FileInputStream("src/test/resources/valid_cn_x509.cert")) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(inStream);

            String issuerDn = Crypto.extractIssuerDn(cert);
            assertNotNull(issuerDn);
            assertTrue(issuerDn.contains("athenz.syncer"));
        }
    }

    @Test
    public void testExtractIssuerDnBundleNullAndEmpty() {
        Set<String> result = Crypto.extractIssuerDn((String) null);
        assertTrue(result.isEmpty());

        result = Crypto.extractIssuerDn("");
        assertTrue(result.isEmpty());
    }

    @Test
    public void testExtractPublicKeyWithExplicitECType() {
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        try {
            PrivateKey explicitECPrivateKey = convertECDSAToECPrivateKey(privateKey);
            Crypto.extractPublicKey(explicitECPrivateKey);
        } catch (CryptoException e) {
            fail();
        }
    }

    public static PrivateKey convertECDSAToECPrivateKey(PrivateKey privateKey) throws CryptoException {
        try {
            KeyFactory kf = KeyFactory.getInstance("EC", "BC");
            BCECPrivateKey ecPrivKey = (BCECPrivateKey) privateKey;
            ECParameterSpec ecParamSpec = ecPrivKey.getParameters();
            ECPrivateKeySpec keySpec = new ECPrivateKeySpec(ecPrivKey.getS(), ecParamSpec);
            return kf.generatePrivate(keySpec);
        } catch (NoSuchProviderException | NoSuchAlgorithmException | InvalidKeySpecException ex) {
            throw new CryptoException("Failed to convert ECDSA private key to EC private key");
        }
    }

    @Test
    public void testMlDsaSupport() throws Exception {
        assertTrue(Crypto.isMlDsa("ML-DSA-65"));
        assertTrue(Crypto.isMlDsa("ML-DSA"));
        assertFalse(Crypto.isMlDsa("RSA"));
        assertFalse(Crypto.isMlDsa(null));
        assertEquals(Crypto.getSignatureAlgorithm("ML-DSA-65", "SHA256"), "ML-DSA-65");

        java.security.KeyPair kp = java.security.KeyPairGenerator.getInstance("ML-DSA-65", "BC").generateKeyPair();
        assertEquals(Crypto.extractPublicKey(kp.getPrivate()), kp.getPublic());

        String csr = Crypto.generateX509CSR(kp.getPrivate(), kp.getPublic(), "CN=ml-dsa,O=Athenz,C=US", null);
        assertNotNull(Crypto.getPKCS10CertRequest(csr));

        java.security.PrivateKey foreign = new java.security.PrivateKey() {
            public String getAlgorithm() { return "ML-DSA-65"; }
            public String getFormat() { return null; }
            public byte[] getEncoded() { return null; }
        };
        try {
            Crypto.extractPublicKey(foreign);
            fail();
        } catch (CryptoException ignored) {
        }
    }
}
