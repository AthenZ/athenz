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
package com.yahoo.athenz.auth.token;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.yahoo.athenz.auth.KeyStore;
import com.yahoo.athenz.auth.ServerPrivateKey;
import com.yahoo.athenz.auth.token.jwts.JwtsHelper;
import com.yahoo.athenz.auth.token.jwts.JwtsSigningKeyResolver;
import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.auth.util.CryptoException;
import org.mockito.Mockito;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import javax.net.ssl.SSLContext;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.text.ParseException;
import java.time.Instant;
import java.util.*;

import static org.testng.Assert.*;

public class AccessTokenTest {

    private final ClassLoader classLoader = this.getClass().getClassLoader();

    private final File ecPrivateKey = new File("./src/test/resources/unit_test_ec_private.key");
    private final File ecPublicKey = new File("./src/test/resources/ec_public.key");

    void setAccessCommonFields(AccessToken accessToken, long now) {
        accessToken.setAuthTime(now);
        accessToken.setJwtId("jwt-id001");
        accessToken.setSubject("athenz.api");
        accessToken.setUserId("userid");
        accessToken.setExpiryTime(now + 3600);
        accessToken.setIssueTime(now);
        accessToken.setClientId("mtls");
        accessToken.setAudience("coretech");
        accessToken.setVersion(1);
        accessToken.setIssuer("athenz");
        accessToken.setProxyPrincipal("proxy.user");
        accessToken.setConfirmEntry("x5t#uri", "spiffe://athenz/sa/api");
        accessToken.setActEntry("sub", "user.sub1");
        accessToken.setMayActEntry("sub", "user.sub2");
        accessToken.setAuthorizationDetails("[{\"type\":\"message_access\",\"data\":\"resource\"}]");
        accessToken.setPrincipalIssuer("athenz");

        try {
            Path path = Paths.get("src/test/resources/mtls_token_spec.cert");
            String certStr = new String(Files.readAllBytes(path));
            X509Certificate cert = Crypto.loadX509Certificate(certStr);
            accessToken.setConfirmX509CertHash(cert);
        } catch (IOException ignored) {
            fail();
        }
    }

    AccessToken createAccessToken(long now) {

        AccessToken accessToken = new AccessToken();
        setAccessCommonFields(accessToken, now);
        accessToken.setScope(Collections.singletonList("readers"));

        return accessToken;
    }

    AccessToken createAccessTokenMultipleRoles(long now) {

        AccessToken accessToken = new AccessToken();
        setAccessCommonFields(accessToken, now);
        accessToken.setScope(Arrays.asList("readers", "writers"));

        return accessToken;
    }

    void validateAccessTokenCommon(AccessToken accessToken, long now) {
        assertEquals(now, accessToken.getAuthTime());
        assertEquals(accessToken.getSubject(), "athenz.api");
        assertEquals(accessToken.getUserId(), "userid");
        assertEquals(accessToken.getExpiryTime(), now + 3600);
        assertEquals(accessToken.getIssueTime(), now);
        assertEquals(accessToken.getClientId(), "mtls");
        assertEquals(accessToken.getAudience(), "coretech");
        assertEquals(accessToken.getVersion(), 1);
        assertEquals(accessToken.getIssuer(), "athenz");
        assertEquals(accessToken.getProxyPrincipal(), "proxy.user");
        LinkedHashMap<String, Object> confirm = accessToken.getConfirm();
        assertNotNull(confirm);
        assertEquals(confirm.get("x5t#S256"), "A4DtL2JmUMhAsvJj5tKyn64SqzmuXbMrJa0n761y5v0");
        assertEquals(accessToken.getConfirmEntry("x5t#S256"), "A4DtL2JmUMhAsvJj5tKyn64SqzmuXbMrJa0n761y5v0");
        assertEquals(confirm.get("x5t#uri"), "spiffe://athenz/sa/api");
        assertEquals(accessToken.getConfirmEntry("x5t#uri"), "spiffe://athenz/sa/api");
        assertNull(accessToken.getConfirmEntry("unknown"));
        assertEquals(accessToken.getAuthorizationDetails(), "[{\"type\":\"message_access\",\"data\":\"resource\"}]");
        assertEquals(accessToken.getPrincipalIssuer(), "athenz");

        try {
            Path path = Paths.get("src/test/resources/mtls_token_spec.cert");
            String certStr = new String(Files.readAllBytes(path));
            X509Certificate cert = Crypto.loadX509Certificate(certStr);
            final String cnfHash = (String) accessToken.getConfirmEntry(AccessToken.CLAIM_CONFIRM_X509_HASH);
            assertTrue(accessToken.confirmX509CertHash(cert, cnfHash));
        } catch (IOException ignored) {
            fail();
        }
    }

    void validateAccessToken(AccessToken accessToken, long now) {
        validateAccessTokenCommon(accessToken, now);
        assertEquals(accessToken.getScope().size(), 1);
        assertTrue(accessToken.getScope().contains("readers"));
        assertEquals(accessToken.getScopeStd(), "readers");
    }

    void validateAccessTokenMultipleRoles(AccessToken accessToken, long now) {
        validateAccessTokenCommon(accessToken, now);
        assertEquals(accessToken.getScope().size(), 2);
        assertTrue(accessToken.getScope().contains("readers"));
        assertTrue(accessToken.getScope().contains("writers"));
        assertEquals(accessToken.getScopeStd(), "readers writers");
        assertEquals(accessToken.getJwtId(), "jwt-id001");
    }

    private void resetConfProperty(final String oldConf) {
        if (oldConf == null) {
            System.clearProperty(JwtsSigningKeyResolver.ZTS_PROP_ATHENZ_CONF);
        } else {
            System.setProperty(JwtsSigningKeyResolver.ZTS_PROP_ATHENZ_CONF, oldConf);
        }
    }

    @BeforeMethod
    public void setup() {
        AccessToken.setAccessTokenCertOffset(3600);
    }

    @Test
    public void testAccessToken() throws JOSEException, ParseException {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // verify the getters

        validateAccessToken(accessToken, now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        JWSVerifier verifier = new ECDSAVerifier((ECPublicKey) publicKey);
        SignedJWT signedJWT = SignedJWT.parse(accessJws);
        assertTrue(signedJWT.verify(verifier));
        JWTClaimsSet claimsSet = signedJWT.getJWTClaimsSet();
        assertNotNull(claimsSet);

        assertEquals(claimsSet.getSubject(), "athenz.api");
        assertEquals(JwtsHelper.getAudience(claimsSet), "coretech");
        assertEquals(claimsSet.getIssuer(), "athenz");
        assertEquals(claimsSet.getJWTID(), "jwt-id001");
        assertEquals(claimsSet.getStringClaim("scope"), "readers");
        List<String> scopes = claimsSet.getStringListClaim("scp");
        assertNotNull(scopes);
        assertEquals(scopes.size(), 1);
        assertEquals(scopes.get(0), "readers");

        Map <?, ?> act = (Map<?, ?>) claimsSet.getClaim("act");
        assertEquals(act.get("sub"), "user.sub1");

        Map <?, ?> mayAct = (Map<?, ?>) claimsSet.getClaim("may_act");
        assertEquals(mayAct.get("sub"), "user.sub2");
    }

    @Test
    public void testAccessTokenWtihCustomClaims() throws JOSEException, ParseException {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // custom claims should return true
        assertTrue(accessToken.setCustomClaim("preferred_email", "noreply@athenz.io"));
        String[] emails = new String[] {"noreply1@athenz.io", "noreply2@athenz.io"};
        assertTrue(accessToken.setCustomClaim("emails", emails));

        // standard claims should return failure

        assertFalse(accessToken.setCustomClaim(AccessToken.CLAIM_SCOPE, "admins"));
        assertFalse(accessToken.setCustomClaim(AccessToken.CLAIM_SUBJECT, "subject"));

        // verify the getters

        validateAccessToken(accessToken, now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        JWSVerifier verifier = new ECDSAVerifier((ECPublicKey) publicKey);
        SignedJWT signedJWT = SignedJWT.parse(accessJws);
        assertTrue(signedJWT.verify(verifier));
        JWTClaimsSet claimsSet = signedJWT.getJWTClaimsSet();
        assertNotNull(claimsSet);

        assertEquals(claimsSet.getSubject(), "athenz.api");
        assertEquals(JwtsHelper.getAudience(claimsSet), "coretech");
        assertEquals(claimsSet.getIssuer(), "athenz");
        assertEquals(claimsSet.getJWTID(), "jwt-id001");
        assertEquals(claimsSet.getStringClaim("scope"), "readers");
        List<String> scopes = claimsSet.getStringListClaim("scp");
        assertNotNull(scopes);
        assertEquals(scopes.size(), 1);
        assertEquals(scopes.get(0), "readers");
        assertEquals(claimsSet.getClaim("preferred_email"), "noreply@athenz.io");
        assertEquals(claimsSet.getClaim("emails"), Arrays.asList(emails));
    }

    @Test
    public void testAccessTokenMultipleRoles() throws JOSEException, ParseException {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessTokenMultipleRoles(now);

        // verify the getters

        validateAccessTokenMultipleRoles(accessToken, now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        JWSVerifier verifier = new ECDSAVerifier((ECPublicKey) publicKey);
        SignedJWT signedJWT = SignedJWT.parse(accessJws);
        assertTrue(signedJWT.verify(verifier));
        JWTClaimsSet claimsSet = signedJWT.getJWTClaimsSet();
        assertNotNull(claimsSet);

        assertEquals(claimsSet.getSubject(), "athenz.api");
        assertEquals(JwtsHelper.getAudience(claimsSet), "coretech");
        assertEquals(claimsSet.getIssuer(), "athenz");
        assertEquals(claimsSet.getJWTID(), "jwt-id001");
        assertEquals(claimsSet.getStringClaim("scope"), "readers writers");
        List<String> scopes = claimsSet.getStringListClaim("scp");
        assertNotNull(scopes);
        assertEquals(scopes.size(), 2);
        assertEquals(scopes.get(0), "readers");
        assertEquals(scopes.get(1), "writers");
    }

    @Test
    public void testAccessTokenWithX509Cert() throws IOException {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        Path path = Paths.get("src/test/resources/mtls_token_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        AccessToken checkToken = new AccessToken(accessJws, resolver, cert);
        assertEquals(checkToken.getClaim("sub"), "athenz.api");
        assertEquals(checkToken.getTokenType(), "at+jwt");
        validateAccessToken(checkToken, now);
    }

    @Test
    public void testAccessTokenWithMismatchX509Cert() throws IOException {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        // use a different cert than one used for signing

        Path path = Paths.get("src/test/resources/rsa_public_x509.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        try {
            new AccessToken(accessJws, resolver, cert);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("X.509 Certificate Confirmation failure"));
        }
    }

    @Test
    public void testAccessTokenSignedToken() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        AccessToken checkToken = new AccessToken(accessJws, resolver);
        validateAccessToken(checkToken, now);
    }

    @Test
    public void testAccessTokenWithoutSignedToken() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        // remove the signature part from the token

        int idx = accessJws.lastIndexOf('.');
        final String unsignedJws = accessJws.substring(0, idx + 1);

        try {
            new AccessToken(unsignedJws, resolver);
            fail();
        } catch (CryptoException ignored) {
        }
    }

    @Test
    public void testAccessTokenWithNoneAlgorithm() {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);

        // now get the unsigned token with none algorithm

        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .subject(accessToken.subject)
                .jwtID(accessToken.jwtId)
                .issueTime(Date.from(Instant.ofEpochSecond(accessToken.issueTime)))
                .expirationTime(Date.from(Instant.ofEpochSecond(accessToken.expiryTime)))
                .issuer(accessToken.issuer)
                .audience(accessToken.audience)
                .claim(AccessToken.CLAIM_AUTH_TIME, accessToken.authTime)
                .claim(AccessToken.CLAIM_VERSION, accessToken.version)
                .claim(AccessToken.CLAIM_SCOPE, accessToken.getScope())
                .claim(AccessToken.CLAIM_SCOPE_STD, accessToken.getScopeStd())
                .claim(AccessToken.CLAIM_UID, accessToken.getUserId())
                .claim(AccessToken.CLAIM_CLIENT_ID, accessToken.getClientId())
                .claim(AccessToken.CLAIM_CONFIRM, accessToken.getConfirm())
                .claim(AccessToken.CLAIM_PROXY, accessToken.getProxyPrincipal())
                .claim(AccessToken.CLAIM_AUTHZ_DETAILS, accessToken.getAuthorizationDetails())
                .build();

        PlainJWT signedJWT = new PlainJWT(claimsSet);
        final String accessJws = signedJWT.serialize();

        // without a key resolver we should be able to parse the token

        AccessToken checkToken = new AccessToken(accessJws, (JwtsSigningKeyResolver) null);
        assertNotNull(checkToken);

        // with a key resolver we must get a failure

        try {
            final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
            JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

            new AccessToken(accessJws, resolver);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Unsecured (plain) JWTs are rejected"));
        }
    }

    @Test
    public void testAccessTokenSignedTokenPublicKey() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        AccessToken checkToken = new AccessToken(accessJws, Crypto.loadPublicKey(ecPublicKey));
        validateAccessToken(checkToken, now);
    }

    @DataProvider(name = "serverSigningKeys")
    public static Object[][] serverSigningKeys() {
        return new Object[][] {
                { "EC", "secp384r1", true, "ES384" },
                { "EC", "secp521r1", true, "ES512" },
                { "RSA", "3072", true, "RS256" },
                { "RSA", "3072", false, "RS384" },
                { "RSA", "4096", false, "RS512" },
        };
    }

    @Test(dataProvider = "serverSigningKeys")
    public void testAccessTokenServerSigningKeys(final String keyType, final String keyParam,
            boolean rsaUseRS256, final String algorithm) throws Exception {

        KeyPairGenerator generator = KeyPairGenerator.getInstance(keyType);
        if ("EC".equals(keyType)) {
            generator.initialize(new ECGenParameterSpec(keyParam));
        } else {
            generator.initialize(Integer.parseInt(keyParam));
        }
        KeyPair keyPair = generator.generateKeyPair();

        System.setProperty(ServerPrivateKey.PROP_RSA_USE_RS256, Boolean.toString(rsaUseRS256));
        ServerPrivateKey serverKey;
        try {
            serverKey = new ServerPrivateKey(keyPair.getPrivate(), "key-1");
        } finally {
            System.clearProperty(ServerPrivateKey.PROP_RSA_USE_RS256);
        }
        assertEquals(serverKey.getAlgorithm(), algorithm);

        long now = System.currentTimeMillis() / 1000;
        String accessJws = createAccessToken(now).getSignedToken(serverKey.getKey(), serverKey.getId(),
                serverKey.getAlgorithm());
        assertNotNull(accessJws);
        assertEquals(SignedJWT.parse(accessJws).getHeader().getAlgorithm().getName(), algorithm);

        // validate with the public key directly

        validateAccessToken(new AccessToken(accessJws, keyPair.getPublic()), now);

        // validate through a jwks whose alg matches the token

        validateAccessToken(new AccessToken(accessJws, getJwksProcessor(keyPair, algorithm)), now);

        // a jwk that advertises a different alg must not be selected

        final String otherAlgorithm = "EC".equals(keyType) ? "ES256" : ("RS256".equals(algorithm) ? "RS512" : "RS256");
        try {
            new AccessToken(accessJws, getJwksProcessor(keyPair, otherAlgorithm));
            fail();
        } catch (CryptoException ignored) {
        }
    }

    @Test
    public void testAccessTokenRsaJwkWithoutAlg() throws Exception {

        // a jwk without an alg must accept tokens signed with any rsa algorithm
        // so RS256 tokens issued before switching to RS384 remain valid

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair keyPair = generator.generateKeyPair();

        long now = System.currentTimeMillis() / 1000;
        for (String algorithm : new String[] { "RS256", "RS384" }) {
            String accessJws = createAccessToken(now).getSignedToken(keyPair.getPrivate(), "key-1", algorithm);
            validateAccessToken(new AccessToken(accessJws, getJwksProcessor(keyPair, null)), now);
        }
    }

    private ConfigurableJWTProcessor<SecurityContext> getJwksProcessor(KeyPair keyPair, final String algorithm) {

        JWK jwk;
        if (keyPair.getPublic() instanceof ECPublicKey) {
            ECPublicKey ecPublicKey = (ECPublicKey) keyPair.getPublic();
            jwk = new ECKey.Builder(Curve.forECParameterSpec(ecPublicKey.getParams()), ecPublicKey)
                    .keyID("key-1").algorithm(JWSAlgorithm.parse(algorithm)).build();
        } else {
            jwk = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                    .keyID("key-1").algorithm(algorithm == null ? null : JWSAlgorithm.parse(algorithm)).build();
        }
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
        jwtProcessor.setJWSTypeVerifier(JwtsHelper.JWT_TYPE_VERIFIER);
        jwtProcessor.setJWSKeySelector(new JWSVerificationKeySelector<>(JwtsHelper.JWS_SUPPORTED_ALGORITHMS,
                new ImmutableJWKSet<>(new JWKSet(jwk))));
        return jwtProcessor;
    }

    @Test
    public void testAccessTokenSignedTokenConfigFile() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        AccessToken checkToken = new AccessToken(accessJws, resolver);
        validateAccessToken(checkToken, now);
    }

    @Test
    public void testAccessTokenSignedTokenOldConfigFile() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        final String confPath = "src/test/resources/athenz.conf";
        final String oldConf = System.setProperty(JwtsSigningKeyResolver.ZTS_PROP_ATHENZ_CONF, confPath);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("athenz-no-keys_jwk.conf")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        AccessToken checkToken = new AccessToken(accessJws, resolver);
        validateAccessToken(checkToken, now);

        // without backup config we won't be able to parse it

        resolver = new JwtsSigningKeyResolver(jwksUri, null, null, true);
        try {
            new AccessToken(accessJws, resolver);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("no matching key(s) found"));
        }
        resetConfProperty(oldConf);
    }

    @Test
    public void testAccessTokenSignedTokenConfigFileUnknownKey() {
        testAccessTokenSignedTokenConfigFileNoKeys("athenz_jwks.conf");
        testAccessTokenSignedTokenConfigFileNoKeys("athenz-no-keys_jwk.conf");
        testAccessTokenSignedTokenConfigFileNoKeys("athenz-no-valid-keys_jwk.conf");
        testAccessTokenSignedTokenConfigFileNoKeys("");
        // passing invalid file that will generate parse exception
        testAccessTokenSignedTokenConfigFileNoKeys("arg_file");
    }

    void testAccessTokenSignedTokenConfigFileNoKeys(final String keyPath) {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey99", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource(keyPath)).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        try {
            new AccessToken(accessJws, resolver);
            fail();
        } catch (Exception ignored) {
        }
    }

    @Test
    public void testAccessTokenSignedTokenServerKeys() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        String jwksUri = Objects.requireNonNull(classLoader.getResource("athenz_jwks.conf")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        AccessToken checkToken = new AccessToken(accessJws, resolver);
        validateAccessToken(checkToken, now);

        // with the no keys jwk file we should get a failure

        jwksUri = Objects.requireNonNull(classLoader.getResource("athenz-no-keys_jwk.conf")).toString();
        resolver = new JwtsSigningKeyResolver(jwksUri, null);
        try {
            new AccessToken(accessJws, resolver);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("no matching key(s) found"));
        }

        // now verify with sia config file we should get success

        System.setProperty(JwtsSigningKeyResolver.ZTS_PROP_JWK_ATHENZ_CONF,
                new File("src/test/resources/athenz_sia_jwks.conf").getCanonicalPath());
        resolver = new JwtsSigningKeyResolver(jwksUri, null);

        checkToken = new AccessToken(accessJws, resolver);
        validateAccessToken(checkToken, now);

        System.clearProperty(JwtsSigningKeyResolver.ZTS_PROP_JWK_ATHENZ_CONF);
    }

    @Test
    public void testAccessTokenSignedTokenServerKeysFailure() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        SSLContext sslContext = Mockito.mock(SSLContext.class);
        final String jwksUri = Objects.requireNonNull(classLoader.getResource("athenz-no-keys_jwk.conf")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, sslContext);

        try {
            new AccessToken(accessJws, resolver);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("no matching key(s) found"));
        }
    }

    @Test
    public void testAccessTokenExpired() {

        long now = System.currentTimeMillis() / 1000;

        // we allow clock skew of 60 seconds so we'll go
        // back 3600 + 61 to make our token expired
        AccessToken accessToken = createAccessToken(now - 3661);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        try {
            new AccessToken(accessJws, resolver);
            fail();
        } catch (Exception ex) {
            assertTrue(ex.getMessage().contains("Expired"));
        }

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        try {
            new AccessToken(accessJws, publicKey);
            fail();
        } catch (Exception ex) {
            assertTrue(ex.getMessage().contains("Expired"));
        }
    }

    @Test
    public void testAccessTokenNullConfirm() {
        AccessToken accessToken = new AccessToken();
        assertNull(accessToken.getConfirm());
        assertNull(accessToken.getConfirmEntry("key"));
    }

    @Test
    public void testGetX509CertificateHash() throws CertificateEncodingException {

        X509Certificate mockCert = Mockito.mock(X509Certificate.class);
        Mockito.when(mockCert.getEncoded()).thenThrow(new CryptoException());

        AccessToken accessToken = new AccessToken();
        assertNull(accessToken.getX509CertificateHash(mockCert));
    }

    @Test
    public void testConfirmX509CertHashFailure() {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);

        try {
            Path path = Paths.get("src/test/resources/valid_cn_x509.cert");
            String certStr = new String(Files.readAllBytes(path));
            X509Certificate cert = Crypto.loadX509Certificate(certStr);
            final String cnfHash = (String) accessToken.getConfirmEntry(AccessToken.CLAIM_CONFIRM_X509_HASH);
            assertFalse(accessToken.confirmX509CertHash(cert, cnfHash));
        } catch (IOException ignored) {
            fail();
        }
    }

    @Test
    public void testConfirmMTLSBoundTokenNullX509Cert() {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        assertFalse(accessToken.confirmMTLSBoundToken(null, "cnf-hash"));
    }

    @Test
    public void testConfirmMTLSBoundTokenNoHash() {

        AccessToken accessToken = new AccessToken();
        accessToken.setVersion(1);
        accessToken.setIssuer("athenz");
        accessToken.setConfirmEntry("x5t#uri", "spiffe://athenz/sa/api");

        try {
            Path path = Paths.get("src/test/resources/valid_cn_x509.cert");
            String certStr = new String(Files.readAllBytes(path));
            X509Certificate cert = Crypto.loadX509Certificate(certStr);
            assertFalse(accessToken.confirmMTLSBoundToken(cert, "cnf-hash"));
        } catch (IOException ignored) {
            fail();
        }
    }

    AccessToken createUnboundAccessToken(long now) {

        // access token that is not bound to a certificate
        // thus no x5t#S256 confirmation entry

        AccessToken accessToken = new AccessToken();
        accessToken.setAuthTime(now);
        accessToken.setJwtId("jwt-id001");
        accessToken.setSubject("athenz.api");
        accessToken.setUserId("userid");
        accessToken.setExpiryTime(now + 3600);
        accessToken.setIssueTime(now);
        accessToken.setClientId("mtls");
        accessToken.setAudience("coretech");
        accessToken.setVersion(1);
        accessToken.setIssuer("athenz");
        accessToken.setScope(Collections.singletonList("readers"));
        return accessToken;
    }

    @Test
    public void testConfirmMTLSBoundTokenNoHashWithProxyPrincipal() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createUnboundAccessToken(now);
        accessToken.setConfirmProxyPrincipalSpiffeUris(Collections.singletonList("spiffe://athenz/domain1/service1"));
        assertNull(accessToken.getConfirmEntry("x5t#S256"));

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        // the certificate spiffe uri matches one of the proxy principals
        // so the token must be accepted even without a certificate hash

        assertTrue(accessToken.confirmMTLSBoundToken(cert, null));
        assertTrue(accessToken.confirmMTLSBoundToken(cert, "cnf-hash"));

        // now verify the same behavior with a signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        AccessToken checkToken = new AccessToken(accessJws, resolver, cert);
        assertNotNull(checkToken);
        assertNull(checkToken.getConfirmEntry("x5t#S256"));
        List<String> spiffeUris = checkToken.getConfirmProxyPrincpalSpiffeUris();
        assertEquals(spiffeUris.size(), 1);
        assertEquals(spiffeUris.get(0), "spiffe://athenz/domain1/service1");
    }

    @Test
    public void testConfirmMTLSBoundTokenNoHashWithProxyPrincipalMismatch() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createUnboundAccessToken(now);
        accessToken.setConfirmProxyPrincipalSpiffeUris(Collections.singletonList("spiffe://athenz/sports/service1"));

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        // the certificate spiffe uri is not in the proxy principal
        // list so the token must be rejected

        assertFalse(accessToken.confirmMTLSBoundToken(cert, null));

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        try {
            new AccessToken(accessJws, resolver, cert);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Confirmation failure"));
        }
    }

    @Test
    public void testConfirmMTLSBoundTokenNoHashNoProxyPrincipals() throws IOException {

        // token has neither a certificate hash nor proxy principals

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createUnboundAccessToken(now);

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        assertFalse(accessToken.confirmMTLSBoundToken(cert, null));
    }

    @Test
    public void testConfirmMTLSBoundTokenWithProxyNotAllowed() throws IOException {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        Path path = Paths.get("src/test/resources/valid_cn_x509.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        AccessToken.setAccessTokenProxyPrincipals(new HashSet<>());
        assertFalse(accessToken.confirmMTLSBoundToken(cert, "A4DtL2JmUMhAsvJj5tKyn64SqzmuXbMrJa0n761y5v0"));
        AccessToken.setAccessTokenProxyPrincipals(null);
    }

    @Test
    public void testConfirmMTLSBoundTokenWithProxyAllowed() throws IOException {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        Path path = Paths.get("src/test/resources/valid_cn_x509.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        AccessToken.setAccessTokenProxyPrincipals(new HashSet<>(Collections.singletonList("athenz.syncer")));
        assertTrue(accessToken.confirmMTLSBoundToken(cert, "A4DtL2JmUMhAsvJj5tKyn64SqzmuXbMrJa0n761y5v0"));
        AccessToken.setAccessTokenProxyPrincipals(null);
    }

    @Test
    public void testConfirmMTLSBoundTokenCertPrincipalAllowed() throws IOException {

        // our cert issue time is 1565245568
        // so we're going to set token issue time to cert time + 3600 - 100

        AccessToken accessToken = createAccessToken(1565245568 + 3600 - 100);

        Path path = Paths.get("src/test/resources/mtls_token2_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        assertTrue(accessToken.confirmMTLSBoundToken(cert, null));
    }

    @Test
    public void testConfirmMTLSBoundTokenNoCN() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);

        Path path = Paths.get("src/test/resources/no_cn_x509.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        assertFalse(accessToken.confirmMTLSBoundToken(cert, "cnf-hash"));
    }

    @Test
    public void testConfirmX509CertPrincipalNullCert() {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        assertFalse(accessToken.confirmX509CertPrincipal(null, "athenz.proxy", new StringBuilder()));
    }

    @Test
    public void testConfirmX509CertPrincipalCertNoCN() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);

        Path path = Paths.get("src/test/resources/no_cn_x509.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        assertFalse(accessToken.confirmX509CertPrincipal(cert, "athenz.proxy", new StringBuilder()));
    }

    @Test
    public void testConfirmX509CertPrincipalCertCNMismatch() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);

        Path path = Paths.get("src/test/resources/rsa_public_x509.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        assertFalse(accessToken.confirmX509CertPrincipal(cert, "athenz.proxy", new StringBuilder()));
    }

    @Test
    public void testConfirmX509CertProxyPrincipal() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        accessToken.setConfirmProxyPrincipalSpiffeUris(Collections.singletonList("spiffe://athenz/domain1/service1"));

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        AccessToken checkToken = new AccessToken(accessJws, resolver, cert);
        assertNotNull(checkToken);
        List<String> spiffeUris = checkToken.getConfirmProxyPrincpalSpiffeUris();
        assertEquals(spiffeUris.size(), 1);
        assertEquals(spiffeUris.get(0), "spiffe://athenz/domain1/service1");
    }

    @Test
    public void testConfirmX509CertMultipleProxyPrincipal() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        List<String> proxyPrincipalUris = new ArrayList<>();
        proxyPrincipalUris.add("spiffe://athenz/domain1/service2");
        proxyPrincipalUris.add("spiffe://athenz/domain1/service1");
        accessToken.setConfirmProxyPrincipalSpiffeUris(proxyPrincipalUris);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        AccessToken checkToken = new AccessToken(accessJws, resolver, cert);
        assertNotNull(checkToken);
    }

    @Test
    public void testConfirmX509CertMismatchProxyPrincipal() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        accessToken.setConfirmProxyPrincipalSpiffeUris(Collections.singletonList("spiffe://athenz/sports/service1"));

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        try {
            new AccessToken(accessJws, resolver, cert);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Confirmation failure"));
        }
    }

    @Test
    public void testConfirmX509CertInvalidProxyPrincipal() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        accessToken.setConfirmProxyPrincipalSpiffeUris(Collections.singletonList("spiffe://athenz/sports/service1"));

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        try {
            new AccessToken(accessJws, resolver, cert);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Confirmation failure"));
        }
    }

    @Test
    public void testConfirmX509CertInvalidEmptyProxyPrincipal() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        accessToken.setConfirmProxyPrincipalSpiffeUris(Collections.emptyList());

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        try {
            new AccessToken(accessJws, resolver, cert);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Confirmation failure"));
        }
    }

    @Test
    public void testConfirmX509CertInvalidProxyPrincipalDetails() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        accessToken.setConfirmEntry("proxy-principals#spiffe", "spiffe://athenz/sports/service1");

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        try {
            new AccessToken(accessJws, resolver, cert);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Confirmation failure"));
        }
    }

    @Test
    public void testConfirmX509CertNoAuthzDetails() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        accessToken.setAuthorizationDetails(null);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        Path path = Paths.get("src/test/resources/x509_altnames_singleuri.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        try {
            new AccessToken(accessJws, resolver, cert);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Confirmation failure"));
        }
    }

    @Test
    public void testConfirmX509CertPrincipalCertStartTime() throws IOException {

        AccessToken.setAccessTokenCertOffset(3600);

        // our cert issue time is 1565245568
        // so we're going to set token issue time to cert time + 3600 + 100

        AccessToken accessToken = createAccessToken(1565245568 + 3600 + 100);

        Path path = Paths.get("src/test/resources/mtls_token2_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        assertFalse(accessToken.confirmX509CertPrincipal(cert, "mtls", new StringBuilder()));
    }

    @Test
    public void testConfirmX509CertPrincipalCertStartTimeCheckDisabled() throws IOException {

        AccessToken.setAccessTokenCertOffset(-1);

        // our cert issue time is 1565245568
        // so we're going to set token issue time to cert time + 3600 + 100

        AccessToken accessToken = createAccessToken(1565245568 + 3600 + 100);

        Path path = Paths.get("src/test/resources/mtls_token2_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        assertTrue(accessToken.confirmX509CertPrincipal(cert, "mtls", new StringBuilder()));

        AccessToken.setAccessTokenCertOffset(3600);
    }

    @Test
    public void testConfirmX509CertPrincipalCertStartTimePassOffset() throws IOException {

        // our cert issue time is 1565245568
        // so we're going to set token issue time to cert time + 3600 - ACCESS_TOKEN_CERT_OFFSET - 100

        AccessToken accessToken = createAccessToken(1565245568 + 3600 - 3600 - 100);

        Path path = Paths.get("src/test/resources/mtls_token2_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        assertFalse(accessToken.confirmX509CertPrincipal(cert, "mtls", new StringBuilder()));
    }

    @Test
    public void testConfirmX509CertPrincipal() throws IOException {

        // our cert issue time is 1565245568
        // so we're going to set token issue time to cert time + 3600 - 100

        AccessToken accessToken = createAccessToken(1565245568 + 3600 - 100);

        Path path = Paths.get("src/test/resources/mtls_token2_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        assertTrue(accessToken.confirmX509CertPrincipal(cert, "mtls", new StringBuilder()));
    }

    @Test
    public void testConfirmX509CertPrincipalDisable() throws IOException {

        AccessToken.setAccessTokenCertOffset(0);

        // our cert issue time is 1565245568
        // so we're going to set token issue time to cert time + 3600 - 100

        AccessToken accessToken = createAccessToken(1565245568 + 3600 - 100);

        Path path = Paths.get("src/test/resources/mtls_token2_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        assertFalse(accessToken.confirmX509CertPrincipal(cert, "mtls", new StringBuilder()));

        AccessToken.setAccessTokenCertOffset(3600);
    }

    @Test
    public void testInvalidConfirmEntry() {
        AccessToken accessToken = new AccessToken();
        LinkedHashMap<String, Object> confirm = new LinkedHashMap<>();
        confirm.put("proxy-principals#spiffe", "value");
        accessToken.setConfirm(confirm);
        assertNull(accessToken.getConfirmProxyPrincpalSpiffeUris());
    }

    @Test
    public void testGetSignedTokenFailure() {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        assertNull(accessToken.getSignedToken(privateKey, "eckey1", "RS256"));
    }

    @Test
    public void testAccessTokenWithJwtProcessor() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token using jwt processor

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = JwtsHelper.getJWTProcessor(resolver);

        AccessToken checkToken = new AccessToken(accessJws, jwtProcessor);
        validateAccessToken(checkToken, now);
    }

    @Test
    public void testAccessTokenWithJwtProcessorMultipleRoles() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessTokenMultipleRoles(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token using jwt processor

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = JwtsHelper.getJWTProcessor(resolver);

        AccessToken checkToken = new AccessToken(accessJws, jwtProcessor);
        validateAccessTokenMultipleRoles(checkToken, now);
    }

    @Test
    public void testAccessTokenWithJwtProcessorInvalidToken() {

        // create an invalid token string
        final String invalidToken = "invalid.token.string";

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = JwtsHelper.getJWTProcessor(resolver);

        try {
            new AccessToken(invalidToken, jwtProcessor);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Unable to parse token"));
        }
    }

    @Test
    public void testAccessTokenWithJwtProcessorExpiredToken() {

        long now = System.currentTimeMillis() / 1000;

        // we allow clock skew of 60 seconds so we'll go
        // back 3600 + 61 to make our token expired
        AccessToken accessToken = createAccessToken(now - 3661);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token using jwt processor

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = JwtsHelper.getJWTProcessor(resolver);

        try {
            new AccessToken(accessJws, jwtProcessor);
            fail();
        } catch (Exception ex) {
            assertTrue(ex.getMessage().contains("Expired"));
        }
    }

    @Test
    public void testAccessTokenWithJwtProcessorNoSignature() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // remove the signature part from the token

        int idx = accessJws.lastIndexOf('.');
        final String unsignedJws = accessJws.substring(0, idx + 1);

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = JwtsHelper.getJWTProcessor(resolver);

        try {
            new AccessToken(unsignedJws, jwtProcessor);
            fail();
        } catch (CryptoException ignored) {
        }
    }

    @Test
    public void testAccessTokenWithJwtProcessorNoneAlgorithm() {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);

        // now get the unsigned token with none algorithm

        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .subject(accessToken.subject)
                .jwtID(accessToken.jwtId)
                .issueTime(Date.from(Instant.ofEpochSecond(accessToken.issueTime)))
                .expirationTime(Date.from(Instant.ofEpochSecond(accessToken.expiryTime)))
                .issuer(accessToken.issuer)
                .audience(accessToken.audience)
                .claim(AccessToken.CLAIM_AUTH_TIME, accessToken.authTime)
                .claim(AccessToken.CLAIM_VERSION, accessToken.version)
                .claim(AccessToken.CLAIM_SCOPE, accessToken.getScope())
                .claim(AccessToken.CLAIM_SCOPE_STD, accessToken.getScopeStd())
                .claim(AccessToken.CLAIM_UID, accessToken.getUserId())
                .claim(AccessToken.CLAIM_CLIENT_ID, accessToken.getClientId())
                .claim(AccessToken.CLAIM_CONFIRM, accessToken.getConfirm())
                .claim(AccessToken.CLAIM_PROXY, accessToken.getProxyPrincipal())
                .claim(AccessToken.CLAIM_AUTHZ_DETAILS, accessToken.getAuthorizationDetails())
                .build();

        PlainJWT signedJWT = new PlainJWT(claimsSet);
        final String accessJws = signedJWT.serialize();

        // with a jwt processor we must get a failure

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = JwtsHelper.getJWTProcessor(resolver);

        try {
            new AccessToken(accessJws, jwtProcessor);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Unsecured (plain) JWTs are rejected"));
        }
    }

    @Test
    public void testAccessTokenWithJwtProcessorUnknownKey() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token with unknown key

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey99", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token with a jwt processor that doesn't have the key

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("athenz-no-keys_jwk.conf")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = 
            JwtsHelper.getJWTProcessor(resolver);

        try {
            new AccessToken(accessJws, jwtProcessor);
            fail();
        } catch (Exception ignored) {
        }
    }

    @Test
    public void testAccessTokenWithJwtProcessorInvalidSignature() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // tamper with the token by modifying the signature
        int lastDot = accessJws.lastIndexOf('.');
        String tamperedToken = accessJws.substring(0, lastDot) + ".invalidsignature";

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = JwtsHelper.getJWTProcessor(resolver);

        try {
            new AccessToken(tamperedToken, jwtProcessor);
            fail();
        } catch (CryptoException ignored) {
        }
    }

    @Test
    public void testAccessTokenWithJagTypeJwtProcessor() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token using jwt processor

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor =
                JwtsHelper.getJWTProcessor(resolver, JwtsHelper.JWT_JAG_TYPE_VERIFIER);

        // with a jwt processor with jag type we must get a failure

        try {
            new AccessToken(accessJws, jwtProcessor);
            fail();
        } catch (CryptoException ignored) {
        }

        // now let's create a signed token with jag type

        AccessToken jagAccessToken = createAccessToken(now);
        jagAccessToken.setResource("test-resource");
        accessJws = jagAccessToken.getSignedToken(privateKey, "eckey1", "ES256", AccessToken.HDR_TOKEN_JAG);
        assertNotNull(accessJws);

        AccessToken checkToken = new AccessToken(accessJws, jwtProcessor);
        validateAccessToken(checkToken, now);
        assertEquals(checkToken.getResource(), "test-resource");
    }

    @Test
    public void testActFields() throws IOException {

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null);

        Path path = Paths.get("src/test/resources/mtls_token_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);

        AccessToken checkToken = new AccessToken(accessJws, resolver, cert);
        assertNotNull(checkToken);

        assertEquals(checkToken.getAct().get("sub"), "user.sub1");
        assertEquals(checkToken.getMayAct().get("sub"), "user.sub2");

        // add additional fields in the token

        LinkedHashMap<String, Object> act = new LinkedHashMap<>();
        act.put("sub", "user.sub1");
        act.put("iss", "athenz");
        accessToken.setAct(act);

        LinkedHashMap<String, Object> mayAct = new LinkedHashMap<>();
        mayAct.put("sub", "user.sub2");
        mayAct.put("iss", "athenz2");
        accessToken.setMayAct(mayAct);

        // now get the signed token

        accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        checkToken = new AccessToken(accessJws, resolver, cert);
        assertNotNull(checkToken);

        assertEquals(checkToken.getAct().get("sub"), "user.sub1");
        assertEquals(checkToken.getAct().get("iss"), "athenz");

        assertEquals(checkToken.getMayAct().get("sub"), "user.sub2");
        assertEquals(checkToken.getMayAct().get("iss"), "athenz2");
    }

    @Test
    public void testAccessTokenSignedTokenKeyProvider() {

        long now = System.currentTimeMillis() / 1000;

        AccessToken accessToken = createAccessToken(now);

        // now get the signed token

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        // now verify our signed token

        KeyStore keyStore = new KeyStore() {
            @Override
            public String getPublicKey(String domain, String service, String keyId) {
                return null;
            }

            @Override
            public PublicKey getServicePublicKey(String domain, String service, String keyId) {
                return Crypto.loadPublicKey(ecPublicKey);
            }
        };
        AccessToken checkToken = new AccessToken(accessJws, keyStore, "athenz");
        validateAccessToken(checkToken, now);

        Set<String> oauth2Issers = new HashSet<>();
        oauth2Issers.add("athenz");
        AccessToken oauth2Token = new AccessToken(accessJws, keyStore, oauth2Issers);
        validateAccessToken(oauth2Token, now);

        oauth2Issers = new HashSet<>();
        oauth2Issers.add("athenz-issuer");
        oauth2Issers.add("athenz");
        oauth2Token = new AccessToken(accessJws, keyStore, oauth2Issers);
        validateAccessToken(oauth2Token, now);

        // now with a set without a match

        oauth2Issers = new HashSet<>();
        oauth2Issers.add("athenz-issuer");
        try {
            new AccessToken(accessJws, keyStore, oauth2Issers);
            fail();
        } catch (CryptoException ex) {
            assertTrue(ex.getMessage().contains("Invalid token: mismatched issuer (athenz) and subject (athenz.api)"));
        }
    }

    @Test
    public void testConfirmJwkThumbprint() {

        AccessToken accessToken = new AccessToken();
        assertNull(accessToken.getConfirmJwkThumbprint());

        accessToken.setConfirmJwkThumbprint("jkt-value");
        assertEquals(accessToken.getConfirmJwkThumbprint(), "jkt-value");
        assertEquals(accessToken.getConfirmEntry(AccessToken.CLAIM_CONFIRM_JWK_THUMBPRINT), "jkt-value");

        // a malformed binding is not treated as a token without a binding

        accessToken.setConfirmEntry(AccessToken.CLAIM_CONFIRM_JWK_THUMBPRINT, 1234);
        assertEquals(accessToken.getConfirmJwkThumbprint(), "1234");
    }

    @Test
    public void testAccessTokenWithX509AndJwkConfirmation() throws IOException {

        // a token bound to both the mTLS certificate and a DPoP key must
        // still pass strict mTLS validation (cert offset 0 only allows the
        // hash check) so existing resource servers are not affected

        long now = System.currentTimeMillis() / 1000;
        AccessToken accessToken = createAccessToken(now);
        accessToken.setConfirmJwkThumbprint("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");

        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        String accessJws = accessToken.getSignedToken(privateKey, "eckey1", "ES256");
        assertNotNull(accessJws);

        PublicKey publicKey = Crypto.loadPublicKey(ecPublicKey);
        AccessToken checkToken = new AccessToken(accessJws, publicKey);
        assertEquals(checkToken.getConfirmJwkThumbprint(), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
        assertEquals(checkToken.getConfirmEntry(AccessToken.CLAIM_CONFIRM_X509_HASH),
                "A4DtL2JmUMhAsvJj5tKyn64SqzmuXbMrJa0n761y5v0");

        // cnf member order is deterministic: x5t#uri, x5t#S256 and then jkt

        List<String> keys = new ArrayList<>(accessToken.getConfirm().keySet());
        assertEquals(keys, Arrays.asList("x5t#uri", AccessToken.CLAIM_CONFIRM_X509_HASH,
                AccessToken.CLAIM_CONFIRM_JWK_THUMBPRINT));

        Path path = Paths.get("src/test/resources/mtls_token_spec.cert");
        X509Certificate cert = Crypto.loadX509Certificate(new String(Files.readAllBytes(path)));

        AccessToken.setAccessTokenCertOffset(0);
        try {
            assertTrue(checkToken.confirmMTLSBoundToken(cert, null));
            assertTrue(checkToken.confirmMTLSBoundToken(cert, "A4DtL2JmUMhAsvJj5tKyn64SqzmuXbMrJa0n761y5v0"));
        } finally {
            AccessToken.setAccessTokenCertOffset(3600);
        }
    }
}
