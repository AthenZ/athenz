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
package com.yahoo.athenz.auth;

import com.nimbusds.jose.JWSAlgorithm;
import com.yahoo.athenz.auth.util.Crypto;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.testng.annotations.Test;

import java.io.File;
import java.security.KeyPairGenerator;
import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECGenParameterSpec;

import static org.testng.Assert.*;

public class ServerPrivateKeyTest {

    private static final BouncyCastleProvider BC = new BouncyCastleProvider();

    // key without any algorithm specific interfaces, similar to hardware backed keys
    private static class OpaquePrivateKey implements PrivateKey {
        private final String algorithm;
        OpaquePrivateKey(final String algorithm) {
            this.algorithm = algorithm;
        }
        @Override
        public String getAlgorithm() {
            return algorithm;
        }
        @Override
        public String getFormat() {
            return null;
        }
        @Override
        public byte[] getEncoded() {
            return null;
        }
    }

    private static class NoParamsECPrivateKey extends OpaquePrivateKey implements ECPrivateKey {
        NoParamsECPrivateKey() {
            super("EC");
        }
        @Override
        public BigInteger getS() {
            return BigInteger.ONE;
        }
        @Override
        public ECParameterSpec getParams() {
            return null;
        }
    }

    private static PrivateKey generateECKey(final String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", BC);
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair().getPrivate();
    }

    private static PrivateKey generateRSAKey(int bits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits);
        return generator.generateKeyPair().getPrivate();
    }

    @Test
    public void testServerPrivateKeyRSA() {

        final File rsaPrivateKey = new File("./src/test/resources/unit_test_rsa_private.key");
        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);

        ServerPrivateKey key = new ServerPrivateKey(privateKey, "zms.1");
        assertEquals(key.getKey(), privateKey);
        assertEquals(key.getId(), "zms.1");
        assertEquals(key.getAlgorithm(), JWSAlgorithm.RS256.getName());
        assertEquals(key.getDigestAlgorithm(), Crypto.SHA256);
    }

    @Test
    public void testServerPrivateKeyEC() {

        final File rsaPrivateKey = new File("./src/test/resources/unit_test_ec_private.key");
        PrivateKey privateKey = Crypto.loadPrivateKey(rsaPrivateKey);

        ServerPrivateKey key = new ServerPrivateKey(privateKey, "zms.2");
        assertEquals(key.getKey(), privateKey);
        assertEquals(key.getId(), "zms.2");
        assertEquals(key.getAlgorithm(), JWSAlgorithm.ES256.getName());
        assertEquals(key.getDigestAlgorithm(), Crypto.SHA256);
    }

    @Test
    public void testServerPrivateKeyECP384FromFile() {

        final File ecPrivateKey = new File("./src/test/resources/unit_test_ec_private_param_secp384r1.key");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        ServerPrivateKey key = new ServerPrivateKey(privateKey, "zts.p384");
        assertEquals(key.getAlgorithm(), JWSAlgorithm.ES384.getName());
        assertEquals(key.getDigestAlgorithm(), Crypto.SHA384);
    }

    @Test
    public void testServerPrivateKeyECCurves() throws Exception {

        ServerPrivateKey key = new ServerPrivateKey(generateECKey("secp256r1"), "p256");
        assertEquals(key.getAlgorithm(), JWSAlgorithm.ES256.getName());
        assertEquals(key.getDigestAlgorithm(), Crypto.SHA256);

        key = new ServerPrivateKey(generateECKey("secp384r1"), "p384");
        assertEquals(key.getAlgorithm(), JWSAlgorithm.ES384.getName());
        assertEquals(key.getDigestAlgorithm(), Crypto.SHA384);

        key = new ServerPrivateKey(generateECKey("secp521r1"), "p521");
        assertEquals(key.getAlgorithm(), JWSAlgorithm.ES512.getName());
        assertEquals(key.getDigestAlgorithm(), Crypto.SHA512);
    }

    @Test
    public void testServerPrivateKeyECJdkProvider() throws Exception {

        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        ServerPrivateKey key = new ServerPrivateKey(generator.generateKeyPair().getPrivate(), "p384");
        assertEquals(key.getAlgorithm(), JWSAlgorithm.ES384.getName());
    }

    @Test
    public void testServerPrivateKeyECIgnoresRsaProperty() throws Exception {

        PrivateKey privateKey = generateECKey("secp384r1");
        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(privateKey, true), JWSAlgorithm.ES384.getName());
        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(privateKey, false), JWSAlgorithm.ES384.getName());
    }

    @Test
    public void testServerPrivateKeyUnsupportedCurve() throws Exception {

        PrivateKey privateKey = generateECKey("secp256k1");
        try {
            new ServerPrivateKey(privateKey, "k1");
            fail();
        } catch (IllegalArgumentException ex) {
            assertTrue(ex.getMessage().contains("Unsupported EC curve"));
        }
    }

    @Test
    public void testServerPrivateKeyECWithoutParameters() {

        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(new OpaquePrivateKey("EC"), true),
                JWSAlgorithm.ES256.getName());
        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(new OpaquePrivateKey("ECDSA"), true),
                JWSAlgorithm.ES256.getName());
        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(new NoParamsECPrivateKey(), true),
                JWSAlgorithm.ES256.getName());
    }

    @Test
    public void testServerPrivateKeyMlDsa() throws Exception {

        PrivateKey privateKey = KeyPairGenerator.getInstance("ML-DSA-65", BC).generateKeyPair().getPrivate();
        try {
            new ServerPrivateKey(privateKey, "mldsa");
            fail();
        } catch (IllegalArgumentException ex) {
            assertTrue(ex.getMessage().contains("Unsupported server signing key algorithm"));
        }
    }

    @Test
    public void testServerPrivateKeyUnknownAlgorithm() {

        try {
            new ServerPrivateKey(new OpaquePrivateKey("DSA"), "dsa");
            fail();
        } catch (IllegalArgumentException ex) {
            assertTrue(ex.getMessage().contains("DSA"));
        }
    }

    @Test
    public void testServerPrivateKeyRSASizes() throws Exception {

        PrivateKey rsa2048 = generateRSAKey(2048);
        PrivateKey rsa3072 = generateRSAKey(3072);
        PrivateKey rsa4096 = generateRSAKey(4096);

        // default behavior - always RS256

        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(rsa2048, true), JWSAlgorithm.RS256.getName());
        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(rsa3072, true), JWSAlgorithm.RS256.getName());
        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(rsa4096, true), JWSAlgorithm.RS256.getName());

        // algorithm follows the key size

        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(rsa2048, false), JWSAlgorithm.RS256.getName());
        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(rsa3072, false), JWSAlgorithm.RS384.getName());
        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(rsa4096, false), JWSAlgorithm.RS512.getName());
    }

    @Test
    public void testServerPrivateKeyRSAProperty() throws Exception {

        PrivateKey rsa3072 = generateRSAKey(3072);

        System.clearProperty(ServerPrivateKey.PROP_RSA_USE_RS256);
        assertTrue(ServerPrivateKey.isRsaUseRS256());
        assertEquals(new ServerPrivateKey(rsa3072, "rsa").getAlgorithm(), JWSAlgorithm.RS256.getName());

        System.setProperty(ServerPrivateKey.PROP_RSA_USE_RS256, "true");
        assertTrue(ServerPrivateKey.isRsaUseRS256());
        assertEquals(new ServerPrivateKey(rsa3072, "rsa").getAlgorithm(), JWSAlgorithm.RS256.getName());

        System.setProperty(ServerPrivateKey.PROP_RSA_USE_RS256, "false");
        try {
            assertFalse(ServerPrivateKey.isRsaUseRS256());
            ServerPrivateKey key = new ServerPrivateKey(rsa3072, "rsa");
            assertEquals(key.getAlgorithm(), JWSAlgorithm.RS384.getName());
            assertEquals(key.getDigestAlgorithm(), Crypto.SHA384);
        } finally {
            System.clearProperty(ServerPrivateKey.PROP_RSA_USE_RS256);
        }
    }

    @Test
    public void testServerPrivateKeyRSAWithoutModulus() {

        assertEquals(ServerPrivateKey.resolveJwsAlgorithm(new OpaquePrivateKey("RSA"), true),
                JWSAlgorithm.RS256.getName());
        try {
            ServerPrivateKey.resolveJwsAlgorithm(new OpaquePrivateKey("RSA"), false);
            fail();
        } catch (IllegalArgumentException ex) {
            assertTrue(ex.getMessage().contains(ServerPrivateKey.PROP_RSA_USE_RS256));
        }
    }

    @Test
    public void testGetRsaJwsAlgorithm() {

        assertEquals(ServerPrivateKey.getRsaJwsAlgorithm(512), JWSAlgorithm.RS256.getName());
        assertEquals(ServerPrivateKey.getRsaJwsAlgorithm(2047), JWSAlgorithm.RS256.getName());
        assertEquals(ServerPrivateKey.getRsaJwsAlgorithm(2048), JWSAlgorithm.RS256.getName());
        assertEquals(ServerPrivateKey.getRsaJwsAlgorithm(3071), JWSAlgorithm.RS256.getName());
        assertEquals(ServerPrivateKey.getRsaJwsAlgorithm(3072), JWSAlgorithm.RS384.getName());
        assertEquals(ServerPrivateKey.getRsaJwsAlgorithm(4095), JWSAlgorithm.RS384.getName());
        assertEquals(ServerPrivateKey.getRsaJwsAlgorithm(4096), JWSAlgorithm.RS512.getName());
        assertEquals(ServerPrivateKey.getRsaJwsAlgorithm(8192), JWSAlgorithm.RS512.getName());
    }
}
