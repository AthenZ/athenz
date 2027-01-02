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
package com.yahoo.athenz.zts;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.yahoo.athenz.auth.*;
import com.yahoo.athenz.auth.impl.*;
import com.yahoo.athenz.auth.token.AccessToken;
import com.yahoo.athenz.auth.token.DPoPProof;
import com.yahoo.athenz.auth.token.OAuth2Token;
import com.yahoo.athenz.auth.token.jwts.JwtsHelper;
import com.yahoo.athenz.auth.token.jwts.JwtsSigningKeyResolver;
import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.common.metrics.Metric;
import com.yahoo.athenz.common.server.rest.ServerResourceContext;
import com.yahoo.athenz.common.server.store.ChangeLogStore;
import com.yahoo.athenz.common.server.util.ResourceUtils;
import com.yahoo.athenz.common.utils.SignUtils;
import com.yahoo.athenz.zms.*;
import com.yahoo.athenz.zms.Assertion;
import com.yahoo.athenz.zms.Policy;
import com.yahoo.athenz.zms.ServiceIdentity;
import com.yahoo.athenz.zts.cache.DataCache;
import com.yahoo.athenz.zts.store.CloudStore;
import com.yahoo.athenz.zts.store.DataStore;
import com.yahoo.athenz.zts.store.MockZMSFileChangeLogStore;
import com.yahoo.athenz.zts.token.TokenIssuanceConfig;
import com.yahoo.athenz.zts.token.AccessTokenRequest;
import com.yahoo.athenz.zts.token.AccessTokenScope;
import com.yahoo.athenz.zts.token.TokenConfigOptions;
import com.yahoo.rdl.Struct;
import com.yahoo.rdl.Timestamp;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.GeneralName;
import org.jspecify.annotations.NonNull;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.MockitoAnnotations;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;
import org.testng.annotations.DataProvider;

import java.io.*;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.text.ParseException;
import java.time.Instant;
import java.util.*;

import static com.yahoo.athenz.common.ServerCommonConsts.*;
import static org.testng.Assert.*;

public class ZTSImplAccessTokenTest {

    private final ClassLoader classLoader = this.getClass().getClassLoader();

    private ZTSImpl zts = null;
    private Metric ztsMetric = null;
    private DataStore store = null;
    private PrivateKey privateKey = null;
    private CloudStore cloudStore = null;

    private static final String ZTS_DATA_STORE_PATH = "/tmp/zts_server_unit_tests/zts_root";
    private static final String ZTS_Y64_CERT0 = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlHZk1BMEdDU3FHU0liM0RR"
            + "RUJBUVVBQTRHTkFEQ0JpUUtCZ1FDMXRHU1ZDQTh3bDVldzVZNzZXajJySkFVRApZYW5FSmZLbUFseDVjUS84a"
            + "EtFVWZTU2dwWHIzQ3pkaDFhMjZkbGI3bW1LMjlxbVhKWGg2dW1XOUF5ZlRPS1ZvCis2QVNsb1ZVM2F2dnVmbE"
            + "dVT0VnMmpzbWRha1IyNEtjTGpBdTZRclVlNDE3bEczdDhxU1BJR2pTNUMrQ3NKVXcKaDA0aEh4NWYrUEV3eFY"
            + "0cmJRSURBUUFCCi0tLS0tRU5EIFBVQkxJQyBLRVktLS0tLQo-";
    private static final String ZTS_Y64_PUB_EC = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUZrd0V3WUhLb1pJemowQ0FR"
            + "WUlLb1pJemowREFRY0RRZ0FFalRIckFSU1RsUFNHeVZwUHpjTTFYTG12M3hlYwpic2NDTkRLZU1LdHgwSjRCT"
            + "jFYWjV1bDUrb0dXTDlKZG5DOHZmN3M2SVBjeE92SVp0SDdORklWbit3PT0KLS0tLS1FTkQgUFVCTElDIEtFWS"
            + "0tLS0tCg--";

    private static final String MOCKCLIENTADDR = "10.11.12.13";
    private static final String MTLS_TOKEN_SPEC_CERT_HASH =
            "A4DtL2JmUMhAsvJj5tKyn64SqzmuXbMrJa0n761y5v0";
    private static final String PROXY_PRINCIPAL_SPIFFE_URIS =
            "spiffe://athenz.io/sa/proxy1,spiffe://athenz.io/sa/proxy2";
    private static final List<String> EXPECTED_PROXY_PRINCIPAL_SPIFFE_URIS =
            List.of("spiffe://athenz.io/sa/proxy1", "spiffe://athenz.io/sa/proxy2");
    @Mock private HttpServletRequest  mockServletRequest;
    @Mock private HttpServletResponse mockServletResponse;

    @BeforeClass
    public void setupClass() {
        MockitoAnnotations.openMocks(this);
        Mockito.when(mockServletRequest.getRemoteAddr()).thenReturn(MOCKCLIENTADDR);

        System.setProperty(ZTSConsts.ZTS_PROP_METRIC_FACTORY_CLASS, METRIC_DEFAULT_FACTORY_CLASS);
        System.setProperty(ZTSConsts.ZTS_PROP_PRIVATE_KEY_STORE_FACTORY_CLASS,
                "com.yahoo.athenz.auth.impl.FilePrivateKeyStoreFactory");
        System.setProperty(ZTSConsts.ZTS_PROP_CERT_SIGNER_FACTORY_CLASS,
                "com.yahoo.athenz.zts.cert.impl.SelfCertSignerFactory");
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_private.pem");
        System.setProperty(PROP_ATHENZ_CONF, "src/test/resources/athenz.conf");
        System.setProperty(ZTS_PROP_FILE_NAME, "src/test/resources/zts.properties");
        System.setProperty(ZTSConsts.ZTS_PROP_CERT_REFRESH_IP_FNAME,
                "src/test/resources/cert_refresh_ipblocks.txt");
        System.setProperty(ZTSConsts.ZTS_PROP_CERT_ALLOWED_O_VALUES, "Athenz, Inc.|My Test Company|Athenz|Yahoo");
        System.setProperty(ZTSConsts.ZTS_PROP_NOAUTH_URI_LIST, "/zts/v1/schema,/zts/v1/status");
        System.setProperty(ZTSConsts.ZTS_PROP_VALIDATE_SERVICE_SKIP_DOMAINS, "screwdriver,rbac.*");
        System.setProperty(ZTSConsts.ZTS_PROP_OPENID_ISSUER, "https://athenz.io:4443/zts/v1");

        // setup our metric class

        ztsMetric = new com.yahoo.athenz.common.metrics.impl.NoOpMetric();
    }

    @BeforeMethod
    public void setup() {

        // we want to make sure we start we clean dir structure

        ZTSTestUtils.deleteDirectory(new File(ZTS_DATA_STORE_PATH));

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_private.pem");
        String privKeyName = System.getProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY);
        File privKeyFile = new File(privKeyName);
        String privKey = Crypto.encodedFile(privKeyFile);

        privateKey = Crypto.loadPrivateKey(Crypto.ybase64DecodeString(privKey));

        System.setProperty(ZTSConsts.ZTS_PROP_CERTSIGN_BASE_URI, "https://localhost:443/certsign/v2");

        /* create our data store */

        System.setProperty(ZTSConsts.ZTS_PROP_ROLE_TOKEN_DEFAULT_TIMEOUT, Integer.toString(2400));
        System.setProperty(ZTSConsts.ZTS_PROP_ROLE_TOKEN_MAX_TIMEOUT, Integer.toString(96000));

        System.setProperty(ZTSConsts.ZTS_PROP_AUTHORIZED_PROXY_USERS,
                "user_domain.proxy-user1,user_domain.proxy-user2");

        ChangeLogStore structStore = new MockZMSFileChangeLogStore("/tmp/zts_server_unit_tests/zts_root",
                privateKey, "0");

        cloudStore = new CloudStore();

        System.setProperty(ZTSConsts.ZTS_PROP_CERT_ALLOWED_O_VALUES, "Athenz, Inc.|My Test Company|Athenz|Yahoo");
        System.setProperty(ZTSConsts.ZTS_PROP_NOAUTH_URI_LIST, "/zts/v1/schema,/zts/v1/status");

        System.setProperty(ZTSConsts.ZTS_PROP_SELF_SIGNER_PRIVATE_KEY_FNAME,
                "src/test/resources/unit_test_private_encrypted.key");
        System.setProperty(ZTSConsts.ZTS_PROP_SELF_SIGNER_PRIVATE_KEY_PASSWORD, "athenz");

        ZTSTestUtils.deleteDirectory(new File("/tmp/zts_server_cert_store"));
        System.setProperty(ZTSConsts.ZTS_PROP_CERT_FILE_STORE_PATH, "/tmp/zts_server_cert_store");
        System.setProperty(ZTSConsts.ZTS_PROP_VALIDATE_SERVICE_IDENTITY, "false");
        System.setProperty(ZTSConsts.ZTS_PROP_OPENID_ISSUER, "https://athenz.io:4443/zts/v1");

        // enable ip validation for cert requests

        System.setProperty(ZTSConsts.ZTS_PROP_CERT_REQUEST_VERIFY_IP, "true");

        store = new DataStore(structStore, cloudStore, ztsMetric);
        zts = new ZTSImpl(cloudStore, store);
        ZTSImpl.serverHostName = "localhost";

        // enable openid scope

        AccessTokenScope.setSupportOpenIdScope(true);
        AccessTokenScope.setMaxDomains(1);
    }

    @AfterMethod
    public void shutdown() {
        cloudStore.close();
        ZTSTestUtils.deleteDirectory(new File(ZTS_DATA_STORE_PATH));
        System.clearProperty(ZTSConsts.ZTS_PROP_ROLE_TOKEN_MAX_TIMEOUT);
        System.clearProperty(ZTSConsts.ZTS_PROP_ROLE_TOKEN_DEFAULT_TIMEOUT);
        AccessTokenScope.setMaxDomains(1);
    }

    private ConfigurableJWTProcessor<SecurityContext> createJAGProcessor() {

        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null, null, true);

        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
        jwtProcessor.setJWSTypeVerifier(JwtsHelper.JWT_JAG_TYPE_VERIFIER);

        jwtProcessor.setJWSKeySelector(new JWSVerificationKeySelector<>(JwtsHelper.JWS_SUPPORTED_ALGORITHMS,
                resolver.getKeySource()));
        return jwtProcessor;
    }

    private ConfigurableJWTProcessor<SecurityContext> createTokenProcessor(ServerPrivateKey serverPrivateKey,
            JOSEObjectTypeVerifier<SecurityContext> typeVerifier) {

        PublicKey publicKey = Crypto.extractPublicKey(serverPrivateKey.getKey());
        JWKSet jwkSet;
        if (publicKey instanceof RSAPublicKey) {
            jwkSet = new JWKSet(new RSAKey.Builder((RSAPublicKey) publicKey)
                    .keyID(serverPrivateKey.getId()).build());
        } else {
            ECPublicKey ecPublicKey = (ECPublicKey) publicKey;
            jwkSet = new JWKSet(new ECKey.Builder(Curve.forECParameterSpec(ecPublicKey.getParams()), ecPublicKey)
                    .keyID(serverPrivateKey.getId()).build());
        }

        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
        jwtProcessor.setJWSTypeVerifier(typeVerifier);
        jwtProcessor.setJWSKeySelector(new JWSVerificationKeySelector<>(JwtsHelper.JWS_SUPPORTED_ALGORITHMS,
                new ImmutableJWKSet<>(jwkSet)));
        return jwtProcessor;
    }

    private X509Certificate loadMtlsTokenSpecCertificate() throws IOException {
        Path path = Paths.get("src/test/resources/mtls_token_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        return Crypto.loadX509Certificate(certStr);
    }

    private ServerPrivateKey getServerPrivateKey(ZTSImpl ztsImpl, final String keyType) {

        // look for the preferred key type - RSA or EC.
        // if the preferred key type is not available then default
        // to the other algorithm - e.g. if the preferred is EC
        // and EC key is not available, then default to RSA.
        // Before returning, check again if we have a valid key
        // and if not then it indicates that both RSA and EC keys
        // are null, thus we must have the original single key
        // specified, so that's what we'll return.

        ServerPrivateKey serverPrivateKey;
        switch (keyType) {
            case ZTSConsts.RSA:
                serverPrivateKey = ztsImpl.signingKeys.rsaKey();
                if (serverPrivateKey == null) {
                    serverPrivateKey = ztsImpl.signingKeys.ecKey();
                }
                break;
            case ZTSConsts.EC:
            default:
                serverPrivateKey = ztsImpl.signingKeys.ecKey();
                if (serverPrivateKey == null) {
                    serverPrivateKey = ztsImpl.signingKeys.rsaKey();
                }
                break;
        }
        if (serverPrivateKey == null) {
            serverPrivateKey = ztsImpl.signingKeys.origKey();
        }
        return serverPrivateKey;
    }

    private ResourceContext createResourceContext(Principal principal) {
        ServerResourceContext rsrcCtx = Mockito.mock(ServerResourceContext.class);
        Mockito.when(rsrcCtx.principal()).thenReturn(principal);
        Mockito.when(rsrcCtx.request()).thenReturn(mockServletRequest);
        Mockito.when(mockServletRequest.getRemoteAddr()).thenReturn(MOCKCLIENTADDR);
        Mockito.when(mockServletRequest.isSecure()).thenReturn(true);

        RsrcCtxWrapper rsrcCtxWrapper = Mockito.mock(RsrcCtxWrapper.class);
        Mockito.when(rsrcCtxWrapper.context()).thenReturn(rsrcCtx);
        Mockito.when(rsrcCtxWrapper.principal()).thenReturn(principal);
        Mockito.when(rsrcCtxWrapper.request()).thenReturn(mockServletRequest);
        Mockito.when(rsrcCtxWrapper.response()).thenReturn(mockServletResponse);
        if (principal != null) {
            Mockito.when(rsrcCtxWrapper.logPrincipal()).thenReturn(principal.getFullName());
            Mockito.when(rsrcCtxWrapper.getPrincipalDomain()).thenReturn(principal.getDomain());
        }
        return rsrcCtxWrapper;
    }

    private String lastAccessLogQuery() {
        ArgumentCaptor<Object> query = ArgumentCaptor.forClass(Object.class);
        Mockito.verify(mockServletRequest, Mockito.atLeastOnce()).setAttribute(
                Mockito.eq(REQUEST_URI_ADDL_QUERY), query.capture());
        return (String) query.getValue();
    }

    private String generateRoleName(String domain, String role) {
        return domain + ":role." + role;
    }

    private String generatePolicyName(String domain, String policy) {
        return domain + ":policy." + policy;
    }

    private String generateServiceIdentityName(String domain, String service) {
        return domain + "." + service;
    }

    private SignedDomain createSignedDomain(String domainName, String tenantDomain,
            String serviceName, boolean includeServices) {

        List<RoleMember> writers = new ArrayList<>();
        writers.add(new RoleMember().setMemberName("user_domain.user"));
        writers.add(new RoleMember().setMemberName("user_domain.user1"));
        writers.add(new RoleMember().setMemberName("coretech.jwt"));

        List<RoleMember> readers = new ArrayList<>();
        readers.add(new RoleMember().setMemberName("user_domain.user3"));
        readers.add(new RoleMember().setMemberName("user_domain.user4"));
        readers.add(new RoleMember().setMemberName("user_domain.user1"));

        return createSignedDomain(domainName, tenantDomain, serviceName, writers,
                readers, includeServices);
    }

    private SignedDomain createSignedDomain(String domainName, String tenantDomain,
            String serviceName, List<RoleMember> writers, List<RoleMember> readers,
            boolean includeServices) {

        SignedDomain signedDomain = new SignedDomain();

        List<Role> roles = new ArrayList<>();

        Role role = new Role();
        role.setName(generateRoleName(domainName, "admin"));
        List<RoleMember> members = new ArrayList<>();
        members.add(new RoleMember().setMemberName("user_domain.adminuser"));
        role.setRoleMembers(members);
        roles.add(role);

        role = new Role();
        role.setName(generateRoleName(domainName, "writers"));
        role.setRoleMembers(writers);
        roles.add(role);

        role = new Role();
        role.setName(generateRoleName(domainName, "readers"));
        role.setRoleMembers(readers);
        roles.add(role);

        role = new Role();
        role.setName(generateRoleName(domainName, "tenant.readers"));
        role.setTrust(tenantDomain);
        roles.add(role);

        role = new Role();
        role.setName(generateRoleName(domainName, serviceName + ".tenant." + tenantDomain + ".admin"));
        role.setTrust(tenantDomain);
        roles.add(role);

        List<Entity> entities = new ArrayList<>();
        String authzDetails = "{\"type\":\"message_access\",\"roles\":[" +
                "{\"name\":\"writers\",\"optional\":false},{\"name\":" +
                "\"editors\"}],\"fields\":[{\"name\":\"location\",\"optional\":true}," +
                "{\"name\":\"identifier\",\"optional\":false},{\"name\":\"resource\"}]}";
        Entity entity = new Entity().setName(ResourceUtils.entityResourceName(domainName, "zts.authorization_details_setup1"))
                .setValue(new Struct().with("data", authzDetails));
        entities.add(entity);

        authzDetails = "{\"type\":\"record_access\",\"roles\":[" +
                "{\"name\":\"writers\",\"optional\":false},{\"name\":" +
                "\"editors\"}],\"fields\":[{\"name\":\"location\",\"optional\":true}," +
                "{\"name\":\"identifier\",\"optional\":false}]}";
        entity = new Entity().setName(ResourceUtils.entityResourceName(domainName, "zts.authorization_details_setup2"))
                .setValue(new Struct().with("data", authzDetails));
        entities.add(entity);

        entity = new Entity().setName(ResourceUtils.entityResourceName(domainName, "entity1"))
                .setValue(new Struct().with("key", "value"));
        entities.add(entity);

        // this one is invalid and will be skipped

        authzDetails = "{\"type\":\"record_access\",\"data\":[" +
                "{\"name\":\"writers\",\"optional\":false},{\"name\":" +
                "\"editors\"}],\"fields\":[{\"name\":\"location\",\"optional\":true}," +
                "{\"name\":\"identifier\",\"optional\":false}]}";
        entity = new Entity().setName(ResourceUtils.entityResourceName(domainName, "zts.authorization_details_setup3"))
                .setValue(new Struct().with("data", authzDetails));
        entities.add(entity);

        List<ServiceIdentity> services = new ArrayList<>();

        if (includeServices) {
            services = createServices(domainName, serviceName);
        }

        List<Policy> policies = new ArrayList<>();

        Policy policy = new Policy();
        Assertion assertion = new Assertion();
        assertion.setResource(domainName + ":tenant." + tenantDomain + ".*");
        assertion.setAction("read");
        assertion.setRole(generateRoleName(domainName, "tenant.readers"));

        List<Assertion> assertions = new ArrayList<>();
        assertions.add(assertion);

        policy.setAssertions(assertions);
        policy.setName(generatePolicyName(domainName, "tenant.reader"));
        policies.add(policy);

        // tenant admin domain

        policy = new Policy();
        assertion = new Assertion();
        assertion.setResource(domainName + ":service." + serviceName + ".tenant." + tenantDomain + ".*");
        assertion.setAction("read");
        assertion.setRole(generateRoleName(domainName, serviceName + ".tenant." + tenantDomain + ".admin"));

        assertions = new ArrayList<>();
        assertions.add(assertion);

        policy.setAssertions(assertions);
        policy.setName(generatePolicyName(domainName, serviceName + ".tenant." + tenantDomain + ".admin"));
        policies.add(policy);

        DomainPolicies domainPolicies = new DomainPolicies();
        domainPolicies.setDomain(domainName);
        domainPolicies.setPolicies(policies);

        SignedPolicies signedPolicies = new SignedPolicies();
        signedPolicies.setContents(domainPolicies);
        signedPolicies.setSignature(Crypto.sign(SignUtils.asCanonicalString(domainPolicies), privateKey));
        signedPolicies.setKeyId("0");

        DomainData domain = new DomainData();
        domain.setName(domainName);
        domain.setRoles(roles);
        domain.setGroups(null);
        domain.setServices(services);
        domain.setPolicies(signedPolicies);
        domain.setEntities(entities);
        domain.setModified(Timestamp.fromCurrentTime());

        signedDomain.setDomain(domain);

        signedDomain.setSignature(Crypto.sign(SignUtils.asCanonicalString(domain), privateKey));
        signedDomain.setKeyId("0");

        return signedDomain;
    }

    private void addRoleMemberToSignedDomain(SignedDomain signedDomain, final String domainName,
            final String roleName, final String memberName) {

        DomainData domainData = signedDomain.getDomain();
        List<Role> roles = domainData.getRoles() == null ? new ArrayList<>() : new ArrayList<>(domainData.getRoles());

        Role role = new Role();
        role.setName(generateRoleName(domainName, roleName));
        role.setRoleMembers(Collections.singletonList(new RoleMember().setMemberName(memberName)));
        roles.add(role);

        domainData.setRoles(roles);
        signedDomain.setDomain(domainData);
        signedDomain.setSignature(Crypto.sign(SignUtils.asCanonicalString(domainData), privateKey));
    }

    private List<ServiceIdentity> createServices(String domainName, String serviceName) {
        List<ServiceIdentity> services = new ArrayList<>();
        ServiceIdentity service = new ServiceIdentity();
        service.setName(generateServiceIdentityName(domainName, serviceName));
        service.setProviderEndpoint("https://localhost:4443/zts");
        service.setModified(Timestamp.fromCurrentTime());
        setServicePublicKey(service, "0", ZTS_Y64_CERT0);

        List<String> hosts = new ArrayList<>();
        hosts.add("host1");
        hosts.add("host2");
        service.setHosts(hosts);
        services.add(service);

        service = new ServiceIdentity();
        service.setName(generateServiceIdentityName(domainName, "backup"));
        service.setClientId("client-id-001");
        setServicePublicKey(service, "0", ZTS_Y64_CERT0);

        hosts = new ArrayList<>();
        hosts.add("host2");
        hosts.add("host3");
        service.setHosts(hosts);
        service.setModified(Timestamp.fromCurrentTime());
        services.add(service);

        service = new ServiceIdentity();
        service.setName(generateServiceIdentityName(domainName, "jwt"));
        setServicePublicKey(service, "0", ZTS_Y64_PUB_EC);
        services.add(service);

        return services;
    }

    private void setServicePublicKey(ServiceIdentity service, String id, String key) {
        com.yahoo.athenz.zms.PublicKeyEntry keyEntry = new com.yahoo.athenz.zms.PublicKeyEntry();
        keyEntry.setId(id);
        keyEntry.setKey(key);
        List<com.yahoo.athenz.zms.PublicKeyEntry> listKeys = new ArrayList<>();
        listKeys.add(keyEntry);
        service.setPublicKeys(listKeys);
    }

    @Test
    public void testPostAccessTokenRequest() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String scope = URLEncoder.encode("coretech:domain", StandardCharsets.UTF_8);
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=" + scope);
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers");

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(claimSet.getStringClaim("scope"), "writers");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        Principal principal1 = SimplePrincipal.create("user_domain", "user1",
                "v=U1;d=user_domain;n=user1;s=signature", 0, null);
        ResourceContext context1 = createResourceContext(principal1);

        resp = ztsImpl.postAccessTokenRequest(context1,
                "grant_type=client_credentials&scope=coretech:domain&expires_in=100");
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.readers coretech:role.writers");

        accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);
        assertEquals(Integer.valueOf(100), resp.getExpires_in());

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getSubject(), "user_domain.user1");
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(claimSet.getExpirationTime().getTime() - claimSet.getIssueTime().getTime(), 100 * 1000);
            assertEquals(claimSet.getStringClaim("scope"), "readers writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestWithAudienceAndCrossDomainScope() throws JOSEException {

        AccessTokenScope.setMaxDomains(20);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain mcpHubDomain = createSignedDomain("mcp-hub", "weather", "storage", true);
        addRoleMemberToSignedDomain(mcpHubDomain, "mcp-hub", "api-mcp-accessor", "user_domain.user");
        store.processSignedDomain(mcpHubDomain, false);

        SignedDomain apiDomain = createSignedDomain("api", "weather", "storage", true);
        addRoleMemberToSignedDomain(apiDomain, "api", "docs-getter", "user_domain.user");
        store.processSignedDomain(apiDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String scope = URLEncoder.encode("mcp-hub:role.api-mcp-accessor api:role.docs-getter",
                StandardCharsets.UTF_8);
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&audience=mcp-hub&scope=" + scope);
        assertNotNull(resp);
        assertEquals(resp.getScope(), "api:role.docs-getter api-mcp-accessor");

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "mcp-hub");
            assertEquals(claimSet.getStringClaim("scope"), "api:role.docs-getter api-mcp-accessor");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 2);
            assertTrue(scopes.contains("api-mcp-accessor"));
            assertTrue(scopes.contains("api:role.docs-getter"));
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestDomainScopeDoesNotWidenOtherDomainRoles() throws JOSEException {

        AccessTokenScope.setMaxDomains(20);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        store.processSignedDomain(createSignedDomain("sports", "weather", "storage", true), false);
        store.processSignedDomain(createSignedDomain("weather", "sports", "storage", true), false);

        Principal principal = SimplePrincipal.create("user_domain", "user1",
                "v=U1;d=user_domain;n=user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String scope = URLEncoder.encode("sports:domain weather:role.readers", StandardCharsets.UTF_8);
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&audience=sports&scope=" + scope);

        assertNotNull(resp);
        assertEquals(resp.getScope(), "readers writers weather:role.readers");

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertEquals(claimSet.getStringClaim(AccessToken.CLAIM_SCOPE_STD),
                    "readers writers weather:role.readers");
            List<String> scopes = claimSet.getStringListClaim(AccessToken.CLAIM_SCOPE);
            assertEquals(scopes.size(), 3);
            assertTrue(scopes.contains("readers"));
            assertTrue(scopes.contains("writers"));
            assertTrue(scopes.contains("weather:role.readers"));
            assertFalse(scopes.contains("weather:role.writers"));
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestAudienceMustBeScopeDomain() {

        AccessTokenScope.setMaxDomains(20);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        Principal principal = SimplePrincipal.create("user_domain", "user1",
                "v=U1;d=user_domain;n=user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&audience=sports&scope=weather:role.readers");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("Audience domain must be one of the scope domains"));
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestMultipleScopeDomainsScopeDomainNotFound() {

        AccessTokenScope.setMaxDomains(20);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain mcpHubDomain = createSignedDomain("mcp-hub", "weather", "storage", true);
        addRoleMemberToSignedDomain(mcpHubDomain, "mcp-hub", "api-mcp-accessor", "user_domain.user");
        store.processSignedDomain(mcpHubDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String scope = URLEncoder.encode("mcp-hub:role.api-mcp-accessor api:role.docs-getter",
                StandardCharsets.UTF_8);
        try {
            ztsImpl.postAccessTokenRequest(context, "grant_type=client_credentials&audience=mcp-hub&scope=" + scope);
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.NOT_FOUND);
            assertTrue(ex.getMessage().contains("No such domain: api"));
        }
        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestEmptyProxyPrincipal() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String scope = URLEncoder.encode("coretech:domain", StandardCharsets.UTF_8);
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&proxy_for_principal=&scope=" + scope);
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers");
        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestRoleAuthority() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        SimplePrincipal principal = (SimplePrincipal) SimplePrincipal.create("user_domain", "user1",
                "v=U1;d=user_domain;n=user1;s=signature", 0, new CertificateAuthority());
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        List<String> principalRoles = new ArrayList<>();
        principalRoles.add("coretech:role.readers");
        principal.setRoles(principalRoles);

        // initially we only have a single role so our request
        // is going to be rejected

        try {
            ztsImpl.postAccessTokenRequest(context, "grant_type=client_credentials&scope=coretech:domain");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 403);
        }

        // now add the second role as well

        principalRoles.add("coretech:role.writers");

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain&expires_in=100");
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.readers coretech:role.writers");
        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestmTLSBound() throws IOException, JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(ZTSConsts.ZTS_PROP_PRINCIPAL_IDENTITY_ISSUER_MAP_FNAME, "src/test/resources/principal_identity_issuers.json");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "x509-certificate-details", 0, new CertificateAuthority());
        assertNotNull(principal);

        Path path = Paths.get("src/test/resources/mtls_token_spec.cert");
        String certStr = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(certStr);
        ((SimplePrincipal) principal).setX509Certificate(cert);
        ((SimplePrincipal) principal).setIssuerIdentity(ztsImpl.principalIdentityIssuer.getIssuerIdentity(cert));

        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain");
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers");

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
            assertEquals(claimSet.getStringClaim("scope"), "writers");
            assertEquals(claimSet.getStringClaim("principal_issuer"), "athenz");

            Map<String, Object> cnf = (Map<String, Object>) claimSet.getClaim("cnf");
            assertEquals(cnf.get("x5t#S256"), "A4DtL2JmUMhAsvJj5tKyn64SqzmuXbMrJa0n761y5v0");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        System.clearProperty(ZTSConsts.ZTS_PROP_PRINCIPAL_IDENTITY_ISSUER_MAP_FNAME);
        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestECPrivateKey() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private_ec.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain");
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers");

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
            assertEquals(claimSet.getStringClaim("scope"), "writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }
        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestKeyTypeRSA() throws JOSEException, ParseException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_RSA_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_EC_KEY, "src/test/resources/unit_test_zts_private_ec.pem");
        System.clearProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY);

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        // restore back to our default single key setup

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");
        System.clearProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_RSA_KEY);
        System.clearProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_EC_KEY);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain&key_type=RSA");
        assertNotNull(resp);

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
        assertEquals(signedJWT.getHeader().getAlgorithm(), JWSAlgorithm.RS256);

        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(ztsImpl.signingKeys.rsaKey().getKey()));
        assertTrue(signedJWT.verify(verifier));

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestKeyTypeInvalidFallsBackToDefault() throws JOSEException, ParseException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_RSA_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_EC_KEY, "src/test/resources/unit_test_zts_private_ec.pem");
        System.clearProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY);

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        // restore back to our default single key setup

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");
        System.clearProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_RSA_KEY);
        System.clearProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_EC_KEY);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        // a valid SimpleName, so it passes validation, but neither RSA
        // nor EC - the server falls back to its default (EC) signing key

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain&key_type=unknown-type");
        assertNotNull(resp);

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
        assertEquals(signedJWT.getHeader().getAlgorithm(), JWSAlgorithm.ES256);

        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(ztsImpl.signingKeys.ecKey().getKey()));
        assertTrue(signedJWT.verify(verifier));

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestKeyTypeInvalidSimpleName() {

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            zts.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:domain&key_type=" +
                            URLEncoder.encode("bad key", StandardCharsets.UTF_8));
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
        }
    }

    @Test
    public void testPostAccessTokenRequestSingleRole() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:role.writers");
        assertNotNull(resp);
        assertNull(resp.getScope());

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestOpenIdScope() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String scope = URLEncoder.encode("coretech:domain openid coretech:service.api", StandardCharsets.UTF_8);
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=" + scope + "&expires_in=240&actor=athenz.api");
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers openid");

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        String idToken = resp.getId_token();
        assertNotNull(idToken);

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }

        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getStringClaim("scope"), "writers");
            assertEquals(claimSet.getExpirationTime().getTime() - claimSet.getIssueTime().getTime(), 240 * 1000);
            Map mayActClaim = (Map) claimSet.getClaim("may_act");
            assertNotNull(mayActClaim);
            assertEquals(mayActClaim.get("sub"), "athenz.api");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestOpenIdScopeOpenIDIssuer() throws JOSEException {

        System.setProperty(ZTSConsts.ZTS_PROP_OPENID_ISSUER, "https://openid.athenz.io:4443/zts/v1");
        System.setProperty(ZTSConsts.ZTS_PROP_OAUTH_ISSUER, "https://oauth.athenz.io:4443/zts/v1");

        testPostAccessTokenRequestOpenIdScope("https://openid.athenz.io:4443/zts/v1", "&openid_issuer=true");

        System.clearProperty(ZTSConsts.ZTS_PROP_OAUTH_ISSUER);
        System.clearProperty(ZTSConsts.ZTS_PROP_OPENID_ISSUER);
    }

    @Test
    public void testPostAccessTokenRequestOpenIdScopeOAuthIssuer() throws JOSEException {

        System.setProperty(ZTSConsts.ZTS_PROP_OPENID_ISSUER, "https://openid.athenz.io:4443/zts/v1");
        System.setProperty(ZTSConsts.ZTS_PROP_OAUTH_ISSUER, "https://oauth.athenz.io:4443/zts/v1");

        testPostAccessTokenRequestOpenIdScope("https://oauth.athenz.io:4443/zts/v1", "&openid_issuer=false");

        System.clearProperty(ZTSConsts.ZTS_PROP_OAUTH_ISSUER);
        System.clearProperty(ZTSConsts.ZTS_PROP_OPENID_ISSUER);
    }

    private void testPostAccessTokenRequestOpenIdScope(final String issuer, final String reqComp) throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String scope = URLEncoder.encode("coretech:domain openid coretech:service.api", StandardCharsets.UTF_8);
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=" + scope + "&expires_in=240" + reqComp);
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers openid");

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(issuer, claimSet.getIssuer());
            assertEquals(claimSet.getStringClaim("scope"), "writers");
            assertEquals(claimSet.getExpirationTime().getTime() - claimSet.getIssueTime().getTime(), 240 * 1000);
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        String idTokenStr = resp.getId_token();
        assertNotNull(idTokenStr);

        try {
            SignedJWT signedJWT = SignedJWT.parse(idTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        assertNotNull(claimSet);
        assertEquals(issuer, claimSet.getIssuer());

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestOpenIdScopeMaxTimeout() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        // default max timeout is 12 hours so we'll pick a value
        // bigger than that

        final String scope = URLEncoder.encode("coretech:domain openid coretech:service.api", StandardCharsets.UTF_8);
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=" + scope + "&expires_in=57600");
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers openid");

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        String idToken = resp.getId_token();
        assertNotNull(idToken);
        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(idToken);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        assertNotNull(claimSet);

        // the value should be 12 hours - the default max

        assertEquals(claimSet.getExpirationTime().getTime() - claimSet.getIssueTime().getTime(), 12 * 60 * 60 * 1000);

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestOpenIdScopeOnly() {

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        // we should only get back openid scope

        try {
            final String scope = URLEncoder.encode("coretech:role.role999 openid coretech:service.api", StandardCharsets.UTF_8);
            zts.postAccessTokenRequest(context, "grant_type=client_credentials&scope=" + scope);
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 403);
        }
    }

    @Test
    public void testPostAccessTokenRequestOpenIdScopeOnlyDisabled() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        AccessTokenScope.setSupportOpenIdScope(false);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        // no role access and no openid - we should get back 403
        try {
            final String scope = URLEncoder.encode("coretech:role.role999 openid coretech:service.api", StandardCharsets.UTF_8);
            ztsImpl.postAccessTokenRequest(context, "grant_type=client_credentials&scope=" + scope);
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 403);
        }

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain openid coretech:service.api");
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers");

        assertNotNull(resp.getAccess_token());
        assertNull(resp.getId_token());

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestInvalidDomain() {

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            zts.postAccessTokenRequest(context, "grant_type=client_credentials&scope=sportstest:domain");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 404);
        }
    }

    @Test
    public void testPostAccessTokenRequestNoRoleMatch() {

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            zts.postAccessTokenRequest(context, "grant_type=client_credentials&scope=coretech:role.testrole");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 403);
        }
    }

    @Test
    public void testPostAccessTokenRequestInvalidRequest() {

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            zts.postAccessTokenRequest(context, null);
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
        }

        try {
            zts.postAccessTokenRequest(context, "");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
        }

        try {
            zts.postAccessTokenRequest(context, "grant_type=unknown_type&scope=openid");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("Invalid grant request"));
        }

        try {
            zts.postAccessTokenRequest(context, "grant_type%=client_credentials");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("no grant type provided"));
        }

        try {
            zts.postAccessTokenRequest(context, "grant_type=client_credentials%");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("no grant type provided"));
        }

        try {
            zts.postAccessTokenRequest(context, "grant_type=client_credentials_bad");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("Invalid grant request"));
        }

        try {
            zts.postAccessTokenRequest(context, "grant_type");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("no grant type provided"));
        }

        try {
            zts.postAccessTokenRequest(context, "grant_type=client_credentials");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("no scope provided"));
        }

        try {
            zts.postAccessTokenRequest(context, "grant_type=client_credentials&scope=");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("no scope provided"));
        }
    }

    @Test
    public void testPostAccessTokenRequestProxyUser() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        List<RoleMember> writers = new ArrayList<>();
        writers.add(new RoleMember().setMemberName("user_domain.proxy-user1"));
        writers.add(new RoleMember().setMemberName("user_domain.joe"));

        List<RoleMember> readers = new ArrayList<>();
        readers.add(new RoleMember().setMemberName("user_domain.proxy-user2"));
        readers.add(new RoleMember().setMemberName("user_domain.jane"));

        SignedDomain signedDomain = createSignedDomain("coretech-proxy2", "weather-proxy2", "storage",
                writers, readers, true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=sig", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech-proxy2:domain&proxy_for_principal=user_domain.joe");
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech-proxy2:role.writers");

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);
        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getSubject(), "user_domain.joe");
            assertEquals(claimSet.getStringClaim("proxy"), "user_domain.proxy-user1");
            assertEquals(claimSet.getAudience().get(0), "coretech-proxy2");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestProxyUserMismatchRolesIntersection() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        List<RoleMember> writers = new ArrayList<>();
        writers.add(new RoleMember().setMemberName("user_domain.proxy-user1"));
        writers.add(new RoleMember().setMemberName("user_domain.joe"));

        List<RoleMember> readers = new ArrayList<>();
        readers.add(new RoleMember().setMemberName("user_domain.proxy-user2"));
        readers.add(new RoleMember().setMemberName("user_domain.jane"));
        readers.add(new RoleMember().setMemberName("user_domain.proxy-user1"));

        SignedDomain signedDomain = createSignedDomain("coretech-proxy3", "weather-proxy3", "storage",
                writers, readers, true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=sig", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech-proxy3:domain&proxy_for_principal=user_domain.joe");
        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech-proxy3:role.writers");

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getSubject(), "user_domain.joe");
            assertEquals(claimSet.getStringClaim("proxy"), "user_domain.proxy-user1");
            assertEquals(claimSet.getAudience().get(0), "coretech-proxy3");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestProxyUserMismatchRolesEmptySet() {

        List<RoleMember> writers = new ArrayList<>();
        writers.add(new RoleMember().setMemberName("user_domain.joe"));

        List<RoleMember> readers = new ArrayList<>();
        readers.add(new RoleMember().setMemberName("user_domain.proxy-user2"));
        readers.add(new RoleMember().setMemberName("user_domain.jane"));
        readers.add(new RoleMember().setMemberName("user_domain.proxy-user1"));

        SignedDomain signedDomain = createSignedDomain("coretech-proxy4", "weather-proxy4", "storage",
                writers, readers, true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=sig", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            zts.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech-proxy4:domain&proxy_for_principal=user_domain.joe");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 403);
        }
    }

    @Test
    public void testPostAccessTokenRequestProxyUserOpenidScope() {

        List<RoleMember> writers = new ArrayList<>();
        writers.add(new RoleMember().setMemberName("user_domain.joe"));

        List<RoleMember> readers = new ArrayList<>();
        readers.add(new RoleMember().setMemberName("user_domain.proxy-user2"));
        readers.add(new RoleMember().setMemberName("user_domain.jane"));
        readers.add(new RoleMember().setMemberName("user_domain.proxy-user1"));

        SignedDomain signedDomain = createSignedDomain("coretech-proxy4", "weather-proxy4", "storage",
                writers, readers, true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=sig", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            final String scope = URLEncoder.encode("openid coretech-proxy4:domain coretech-proxy4:service.api",
                    StandardCharsets.UTF_8);
            zts.postAccessTokenRequest(context, "grant_type=client_credentials&scope=" + scope +
                    "&proxy_for_principal=user_domain.jane");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("Proxy Principal cannot request id tokens"));
        }
    }

    @Test
    public void testPostAccessTokenRequestProxyUserSpecificRole() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        List<RoleMember> writers = new ArrayList<>();
        writers.add(new RoleMember().setMemberName("user_domain.proxy-user1"));
        writers.add(new RoleMember().setMemberName("user_domain.joe"));

        List<RoleMember> readers = new ArrayList<>();
        readers.add(new RoleMember().setMemberName("user_domain.proxy-user2"));
        readers.add(new RoleMember().setMemberName("user_domain.jane"));
        readers.add(new RoleMember().setMemberName("user_domain.proxy-user1"));

        SignedDomain signedDomain = createSignedDomain("coretech-proxy4", "weather-proxy4", "storage",
                writers, readers, true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=sig", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech-proxy4:role.writers&proxy_for_principal=user_domain.joe");
        assertNotNull(resp);

        String accessTokenStr = resp.getAccess_token();
        assertNotNull(accessTokenStr);

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getSubject(), "user_domain.joe");
            assertEquals(claimSet.getStringClaim("proxy"), "user_domain.proxy-user1");
            assertEquals(claimSet.getAudience().get(0), "coretech-proxy4");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestWithAuthorizationDetails() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String authzDetails = "[{\"type\":\"message_access\",\"location\":[\"https://location1\"," +
            "\"https://location2\"],\"identifier\":\"id1\"}]";
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
        assertNotNull(resp);
        assertNull(resp.getScope());

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        final String accessTokenStr = resp.getAccess_token();
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
            assertEquals(claimSet.getStringClaim("authorization_details"), authzDetails);
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestWithSystemAuthorizationDetails() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(ZTSConsts.ZTS_PROP_SYSTEM_AUTHZ_DETAILS_PATH, "src/test/resources/system_single_authz_details.json");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        // set back to our zts rsa private key and clear authz details path

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");
        System.clearProperty(ZTSConsts.ZTS_PROP_SYSTEM_AUTHZ_DETAILS_PATH);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        // first role based match

        String authzDetails = "[{\"type\":\"message_access\",\"location\":[\"https://location1\"," +
                "\"https://location2\"],\"identifier\":\"id1\"}]";
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
        assertNotNull(resp);
        assertNull(resp.getScope());

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        String accessTokenStr = resp.getAccess_token();
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
            assertEquals(claimSet.getStringClaim("authorization_details"), authzDetails);
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        // next system based match

        authzDetails = "[{\"type\":\"proxy_access\",\"principal\":[\"spiffe://athenz/sa/api\"]}]";
        resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
        assertNotNull(resp);
        assertNull(resp.getScope());

        accessTokenStr = resp.getAccess_token();
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            assertEquals(claimSet.getStringClaim("authorization_details"), authzDetails);
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        // now match both - role and system based authz details

        authzDetails = "[{\"type\":\"message_access\",\"location\":[\"https://location1\"," +
                "\"https://location2\"],\"identifier\":\"id1\"}," +
                "{\"type\":\"proxy_access\",\"principal\":[\"spiffe://athenz.proxy/sa/api\"]}]";
        resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
        assertNotNull(resp);
        assertNull(resp.getScope());

        accessTokenStr = resp.getAccess_token();
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            assertEquals(claimSet.getStringClaim("authorization_details"), authzDetails);
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestWithSystemAuthorizationDetailsFailures() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(ZTSConsts.ZTS_PROP_SYSTEM_AUTHZ_DETAILS_PATH, "src/test/resources/system_single_authz_details.json");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        // set back to our zts rsa private key and clear authz details path

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");
        System.clearProperty(ZTSConsts.ZTS_PROP_SYSTEM_AUTHZ_DETAILS_PATH);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        String authzDetails = "[{\"type\":\"message_access\",\"location\":[\"https://location1\"," +
                "\"https://location2\"],\"identifier\":\"id1\"}]";

        // no roles - should be rejected due to no match with system filters

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:domain&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details configuration mismatch"));
        }

        // multiple roles - should be rejected due to no match with system filters

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers coretech:role.readers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details configuration mismatch"));
        }

        // missing role configuration - readers has no access

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.readers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details configuration mismatch"));
        }

        // invalid authz details request

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers&authorization_details={\"type\"}");
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Invalid Authorization Details data"));
        }

        // max length restriction

        final TokenIssuanceConfig savedConfig = ztsImpl.tokenIssuanceConfig;
        ztsImpl.tokenIssuanceConfig = new TokenIssuanceConfig.Builder(savedConfig).maxAuthzDetailsLength(10).build();
        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details exceeds configured length limit"));
        }
        ztsImpl.tokenIssuanceConfig = savedConfig;

        // unknown type of authorization details

        authzDetails = "[{\"type\":\"file_access\",\"location\":[\"https://location1\"," +
                "\"https://location2\"],\"identifier\":\"id1\"}]";
        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details configuration mismatch"));
        }

        // unknown field value should be rejected

        authzDetails = "[{\"type\":\"message_access\",\"location\":[\"https://location1\"," +
                "\"https://location2\"],\"uuid\":\"id1\"}]";
        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details configuration mismatch"));
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestWithAuthorizationDetailsFailures() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        String authzDetails = "[{\"type\":\"message_access\",\"location\":[\"https://location1\"," +
                "\"https://location2\"],\"identifier\":\"id1\"}]";

        // no roles - should be rejected

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:domain&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details not valid for this request"));
        }

        // multiple roles - should be rejected

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers coretech:role.readers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details not valid for this request"));
        }

        // missing role configuration - readers has no access

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.readers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details not valid for this request"));
        }

        // invalid authz details request

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers&authorization_details={\"type\"}");
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Invalid Authorization Details data"));
        }

        // max length restriction

        final TokenIssuanceConfig savedConfig = ztsImpl.tokenIssuanceConfig;
        ztsImpl.tokenIssuanceConfig = new TokenIssuanceConfig.Builder(savedConfig).maxAuthzDetailsLength(10).build();
        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details exceeds configured length limit"));
        }
        ztsImpl.tokenIssuanceConfig = savedConfig;

        // unknown type of authorization details

        authzDetails = "[{\"type\":\"file_access\",\"location\":[\"https://location1\"," +
                "\"https://location2\"],\"identifier\":\"id1\"}]";
        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details configuration mismatch"));
        }

        // unknown field value should be rejected

        authzDetails = "[{\"type\":\"message_access\",\"location\":[\"https://location1\"," +
                "\"https://location2\"],\"uuid\":\"id1\"}]";
        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:role.writers&authorization_details=" + authzDetails);
            fail();
        } catch (ResourceException ex) {
            assertTrue(ex.getMessage().contains("Authorization Details configuration mismatch"));
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestWithProxyPrincipals() throws IOException, JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        SimplePrincipal principal = (SimplePrincipal) SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);

        Path path = Paths.get("src/test/resources/athenz.instanceid.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(pem);
        principal.setX509Certificate(cert);

        ResourceContext context = createResourceContext(principal);
        final String proxyPrincipalsEncoded = "spiffe%3A%2F%2Fathenz%2Fsa%2Fapi%2Cspiffe%3A%2F%2Fsports%2Fsa%2Fapi";
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:role.writers&proxy_principal_spiffe_uris=" + proxyPrincipalsEncoded);
        assertNotNull(resp);
        assertNull(resp.getScope());

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        final String accessTokenStr = resp.getAccess_token();
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            claimSet = signedJWT.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");

            Map<String, Object> cnf = (Map<String, Object>) claimSet.getClaim("cnf");
            assertNotNull(cnf);
            assertNotNull(cnf.get("x5t#S256"));
            List<String> spiffeUris = (List<String>) cnf.get("proxy-principals#spiffe");
            assertNotNull(spiffeUris);
            assertEquals(spiffeUris.size(), 2);
            assertTrue(spiffeUris.contains("spiffe://athenz/sa/api"));
            assertTrue(spiffeUris.contains("spiffe://sports/sa/api"));
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestWithProxyPrincipalsNoCertificate() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // principal is not authenticated with a certificate so the token
        // must not be certificate bound but must still include the
        // requested proxy principals in the confirmation claim

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:role.writers&proxy_principal_spiffe_uris="
                + PROXY_PRINCIPAL_SPIFFE_URIS);
        assertNotNull(resp);
        assertNull(resp.getScope());

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);

            Map<String, Object> cnf = claimSet.getJSONObjectClaim("cnf");
            assertNotNull(cnf);
            assertNull(cnf.get("x5t#S256"));
            assertEquals(cnf.get("proxy-principals#spiffe"), EXPECTED_PROXY_PRINCIPAL_SPIFFE_URIS);
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestWithJWTBearerToken() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(ZTSConsts.ZTS_PROP_SYSTEM_AUTHZ_DETAILS_PATH, "src/test/resources/system_single_authz_details.json");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        // set back to our zts rsa private key and clear authz details path

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");
        System.clearProperty(ZTSConsts.ZTS_PROP_SYSTEM_AUTHZ_DETAILS_PATH);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        ResourceContext context = new RsrcCtxWrapper(null, servletRequest, null, null, true,
                null, null, null, "postaccesstoken", null, null);

        // first let's try without any client assertions which should
        // return the request at not authenticated

        try {
            ztsImpl.postAccessTokenRequest(context, "grant_type=client_credentials&scope=coretech:role.writers");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.UNAUTHORIZED);
        }

        // now let's generate our bearer token and try again
        
        long now = System.currentTimeMillis() / 1000;

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        JWSSigner signer = new ECDSASigner((ECPrivateKey) Crypto.loadPrivateKey(privateKeyFile));
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .subject("coretech.jwt")
                .issueTime(Date.from(Instant.ofEpochSecond(now)))
                .expirationTime(Date.from(Instant.ofEpochSecond(now + 3600)))
                .issuer("coretech.jwt")
                .audience(zts.ztsOAuthIssuer)
                .build();

        SignedJWT signedJWT = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("0").build(), claimsSet);
        signedJWT.sign(signer);
        final String jwtToken = signedJWT.serialize();

        // first role based match

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:role.writers" +
                "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" +
                "&client_assertion=" + jwtToken);
        assertNotNull(resp);
        assertNull(resp.getScope());

        ServerPrivateKey privateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        String accessTokenStr = resp.getAccess_token();
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(privateKey.getKey()));
        JWTClaimsSet claimSet = null;
        try {
            SignedJWT signedJWTRes = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWTRes.verify(verifier));
            claimSet = signedJWTRes.getJWTClaimsSet();
        } catch(Exception ex) {
            fail(ex.getMessage());
        }
        try {
            assertNotNull(claimSet);
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(ztsImpl.ztsOAuthIssuer, claimSet.getIssuer());
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestJwtBearerGrantWithAssertion() throws JOSEException {

        // end-to-end coverage for the RFC 7523 jwt-bearer grant type where the
        // request payload carries the access-token assertion in the "assertion"
        // field (no separate client_assertion). The assertion is a self-signed
        // jwt where the requested scope is encoded in the standard "scope" claim
        // and the principal (coretech.jwt) is identified by the issuer/subject.

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        // restore the default rsa private key for any other tests

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // request comes in with no authenticated principal - the principal
        // will be derived from the jwt-bearer assertion itself.

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        ResourceContext context = new RsrcCtxWrapper(null, servletRequest, null, null, true,
                null, null, null, "postaccesstoken", null, null);

        // build the bearer assertion - signed by coretech.jwt using the ec key
        // whose public key is registered with the service identity (key id "0").
        // the assertion uses the at+jwt typ header (RFC 9068) so it is routed
        // through the standard RFC 7523 access token path and not the jag path.

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey assertionPrivateKey = Crypto.loadPrivateKey(privateKeyFile);

        long now = System.currentTimeMillis() / 1000;
        JWSSigner signer = new ECDSASigner((ECPrivateKey) assertionPrivateKey);
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .subject("coretech.jwt")
                .issueTime(Date.from(Instant.ofEpochSecond(now)))
                .expirationTime(Date.from(Instant.ofEpochSecond(now + 3600)))
                .issuer("coretech.jwt")
                .audience(ztsImpl.ztsOAuthIssuer)
                .claim(AccessToken.CLAIM_SCOPE_STD, "coretech:role.writers")
                .build();

        SignedJWT signedAssertion = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256)
                        .type(new JOSEObjectType(AccessToken.HDR_TOKEN_JWT))
                        .keyID("0")
                        .build(),
                claimsSet);
        signedAssertion.sign(signer);
        final String assertionToken = signedAssertion.serialize();

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer"
                        + "&assertion=" + assertionToken);

        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());
        assertEquals(resp.getToken_type(), "Bearer");
        assertTrue(resp.getExpires_in() > 0);

        // requested role matches the only granted role so the response scope
        // should not be set.

        assertNull(resp.getScope());

        // verify the issued access token is signed by the zts server key and
        // contains the expected claims for the coretech.jwt principal.

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet issuedClaims = signedJWT.getJWTClaimsSet();
            assertEquals(issuedClaims.getAudience().get(0), "coretech");
            assertEquals(issuedClaims.getIssuer(), ztsImpl.ztsOAuthIssuer);
            assertEquals(issuedClaims.getStringClaim("client_id"), "coretech.jwt");
            assertEquals(issuedClaims.getSubject(), "coretech.jwt");

            List<String> scopes = issuedClaims.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    private String createJagToken(PrivateKey key, String keyId, String subject, String clientId,
            String scope, String audience, long expiryTime, String athenzCode) {
        try {
            JWSSigner signer = JwtsHelper.getJWSSigner(key);
            long now = System.currentTimeMillis() / 1000;
            JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                    .subject(subject)
                    .issueTime(Date.from(Instant.ofEpochSecond(now)))
                    .expirationTime(Date.from(Instant.ofEpochSecond(expiryTime)))
                    .issuer(clientId)
                    .audience(audience)
                    .claim("client_id", clientId)
                    .claim("scope", scope);
            if (athenzCode != null) {
                builder.claim("athenz_code", athenzCode);
            }
            JWTClaimsSet claimsSet = builder.build();

            SignedJWT signedJWT = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256)
                            .type(new JOSEObjectType(JwtsHelper.TYPE_JWT_JAG))
                            .keyID(keyId)
                            .build(),
                    claimsSet);
            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (JOSEException ex) {
            fail("Failed to create JAG token: " + ex.getMessage());
            return null;
        }
    }
    private String createJagToken(PrivateKey key, String keyId, String subject, String clientId,
            String scope, String audience, long expiryTime) {
        return createJagToken(key, keyId, subject, clientId, scope, audience, expiryTime, null);
    }

    @Test
    public void testProcessJAGTokenExchangeRequestImpersonationSuccess() throws IOException, JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ((SimplePrincipal) principal).setX509Certificate(loadMtlsTokenSpecCertificate());
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                + "&client_assertion=" + createClientAssertionToken(privateKey));

        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers");
        assertNotNull(resp.getAccess_token());
        assertTrue(resp.getExpires_in() > 0);
        assertEquals(resp.getToken_type(), "Bearer");

        // Verify the access token
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(claimSet.getStringClaim("client_id"), "coretech.jwt");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);

            Map<String, Object> cnfClaim = claimSet.getJSONObjectClaim("cnf");
            assertNotNull(cnfClaim);
            assertEquals(cnfClaim.get("x5t#S256"), MTLS_TOKEN_SPEC_CERT_HASH);

            // impersonation does not include `may_act` or `act` claim:
            assertNull(claimSet.getJSONObjectClaim("may_act"));
            assertNull(claimSet.getJSONObjectClaim("act"));
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestSuccessExtraClaims() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(ZTSConsts.ZTS_PROP_PROVIDER_CONFIG_FILE, "src/test/resources/provider.config.json");

        TokenExchangeIdentityProvider provider = new TokenExchangeIdentityProvider() {
            @Override
            public String getTokenIdentity(OAuth2Token token) {
                return "user_domain.user";
            }

            @Override
            public String getTokenAudience(OAuth2Token token) {
                return token.getAudience();
            }

            @Override
            public List<String> getTokenExchangeClaims() {
                return List.of("preferred_email", "athenz_code");
            }
        };

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.providerConfigManager.putProvider("coretech.jwt", provider);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime, "athenz-code");

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey));

        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers");
        assertNotNull(resp.getAccess_token());
        assertTrue(resp.getExpires_in() > 0);
        assertEquals(resp.getToken_type(), "Bearer");

        // Verify the access token
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(claimSet.getStringClaim("client_id"), "coretech.jwt");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);
            assertEquals(claimSet.getClaim("athenz_code"), "athenz-code");

            // impersonation does not include `may_act` or `act` claim:
            assertNull(claimSet.getJSONObjectClaim("may_act"));
            assertNull(claimSet.getJSONObjectClaim("act"));
            assertNull(claimSet.getJSONObjectClaim("cnf"));
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        System.clearProperty(ZTSConsts.ZTS_PROP_PROVIDER_CONFIG_FILE);

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestSuccessWithOpenIDIssuer() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(ZTSConsts.ZTS_PROP_OPENID_ISSUER, "https://openid.athenz.io:4443/zts/v1");
        System.setProperty(ZTSConsts.ZTS_PROP_OAUTH_ISSUER, "https://oauth.athenz.io:4443/zts/v1");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token with OpenID issuer as audience
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", "https://openid.athenz.io:4443/zts/v1", expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                + "&client_assertion=" + createClientAssertionToken(privateKey)
                + "&openid_issuer=true");

        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());

        // Verify the access token has OpenID issuer
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            assertEquals(claimSet.getIssuer(), "https://openid.athenz.io:4443/zts/v1");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        System.clearProperty(ZTSConsts.ZTS_PROP_OPENID_ISSUER);
        System.clearProperty(ZTSConsts.ZTS_PROP_OAUTH_ISSUER);

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeDelegationSuccess() throws IOException, JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        // Delegation requires mTLS (X.509 certificate)
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ((SimplePrincipal) principal).setX509Certificate(loadMtlsTokenSpecCertificate());
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey)
                        + "&actor=api.mcp"
                        + "&proxy_principal_spiffe_uris=" + PROXY_PRINCIPAL_SPIFFE_URIS);

        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers");
        assertNotNull(resp.getAccess_token());
        assertTrue(resp.getExpires_in() > 0);
        assertEquals(resp.getToken_type(), "Bearer");

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(claimSet.getStringClaim("client_id"), "coretech.jwt");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);

            Map<String, Object> cnfClaim = claimSet.getJSONObjectClaim("cnf");
            assertNotNull(cnfClaim);
            assertEquals(cnfClaim.get("x5t#S256"), MTLS_TOKEN_SPEC_CERT_HASH);
            assertEquals(cnfClaim.get("proxy-principals#spiffe"), EXPECTED_PROXY_PRINCIPAL_SPIFFE_URIS);

            // Delegation includes may_act and act claims.
            java.util.Map<String, Object> mayActClaim = claimSet.getJSONObjectClaim("may_act");
            assertNotNull(mayActClaim);
            assertEquals(mayActClaim.get("sub"), "api.mcp");

            java.util.Map<String, Object> actClaim = claimSet.getJSONObjectClaim("act");
            assertNotNull(actClaim);
            assertEquals(actClaim.get("sub"), "coretech.jwt");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }
    }

    @Test
    public void testProcessJAGTokenExchangeDelegationMissingX509() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                            + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                            + "&client_assertion=" + createClientAssertionToken(privateKey)
                            + "&actor=api.mcp");

            fail("Expected ResourceException(403) to be thrown");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 403);
            assertTrue(ex.getMessage().contains("Actor parameter requires X.509 authenticated principal"));
        }
    }

    @Test
    public void testProcessJAGTokenExchangeRequestProxyPrincipalsNoCertificate() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        // client is authenticated with a client assertion and not a certificate
        // so the token must not be certificate bound but must still include
        // the requested proxy principals in the confirmation claim

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey)
                        + "&proxy_principal_spiffe_uris=" + PROXY_PRINCIPAL_SPIFFE_URIS);

        assertNotNull(resp);
        assertEquals(resp.getScope(), "coretech:role.writers");
        assertNotNull(resp.getAccess_token());
        assertEquals(resp.getToken_type(), "Bearer");

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "coretech");
            assertEquals(claimSet.getStringClaim("client_id"), "coretech.jwt");

            Map<String, Object> cnfClaim = claimSet.getJSONObjectClaim("cnf");
            assertNotNull(cnfClaim);
            assertNull(cnfClaim.get("x5t#S256"));
            assertEquals(cnfClaim.get("proxy-principals#spiffe"), EXPECTED_PROXY_PRINCIPAL_SPIFFE_URIS);

            // impersonation does not include `may_act` or `act` claim:
            assertNull(claimSet.getJSONObjectClaim("may_act"));
            assertNull(claimSet.getJSONObjectClaim("act"));
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }
    }

    @Test
    public void testProcessJAGTokenExchangeRequestSuccessGroupsClaim() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        TokenExchangeIdentityProvider provider = new TokenExchangeIdentityProvider() {
            @Override
            public String getTokenIdentity(OAuth2Token token) {
                return "user_domain.user";
            }

            @Override
            public String getTokenAudience(OAuth2Token token) {
                return token.getAudience();
            }

            @Override
            public List<String> getTokenExchangeClaims() {
                return List.of("groups");
            }
        };

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.providerConfigManager.putProvider("coretech.jwt", provider);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey));

        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            // groups claim must equal the scope (scp) list, not a claim from the jagToken
            List<String> groups = claimSet.getStringListClaim("groups");
            assertNotNull(groups);
            assertFalse(groups.isEmpty());
            assertEquals(groups, claimSet.getStringListClaim("scp"));
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }
    }

    @Test
    public void testProcessJAGTokenExchangeRequestSuccessFullArnAudience() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String customAudience = "https://my-service.athenz.io";
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey)
                        + "&full_arn=true&audience=" + customAudience);

        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            // with full_arn=true, the custom audience from the request must be used
            assertEquals(claimSet.getAudience().get(0), customAudience);
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }
    }

    @Test
    public void testProcessJAGTokenExchangeRequestFullArnRoleOrGroupAudienceRejected() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String[] forgedAudiences = {
                "coretech:writers",
                "coretech.api:writers",
                "coretech:role.writers",
                "coretech.api:coretech:role.writers"
        };

        for (String audience : forgedAudiences) {
            try {
                ztsImpl.postAccessTokenRequest(context,
                        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                                + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                                + "&client_assertion=" + createClientAssertionToken(privateKey)
                                + "&full_arn=true&audience=" + audience);
                fail("audience accepted: " + audience);
            } catch (ResourceException ex) {
                assertEquals(ex.getCode(), ResourceException.BAD_REQUEST, audience);
                assertTrue(ex.getMessage().contains("Audience must not be in the form of a role or group reference"),
                        ex.getMessage());
            }
        }
    }

    @Test
    public void testProcessJAGTokenExchangeRequestFullArnNoAudience() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey)
                        + "&full_arn=true");

        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            // with full_arn=true and no audience specified, the domain
            // name must be used as the audience instead of an empty value

            assertEquals(claimSet.getAudience().get(0), "coretech");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }
    }

    @Test
    public void testProcessJAGTokenIssueRequestRoleOrGroupAudienceRejected() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user",
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String[] forgedAudiences = {
                "coretech:writers",
                "coretech.api:writers",
                "coretech:role.writers",
                "coretech.api:coretech:role.writers"
        };

        for (String audience : forgedAudiences) {
            final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken + "&audience=" + audience
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=coretech:role.writers";
            try {
                ztsImpl.postAccessTokenRequest(context, tokenRequest);
                fail("audience accepted: " + audience);
            } catch (ResourceException ex) {
                assertEquals(ex.getCode(), ResourceException.BAD_REQUEST, audience);
                assertTrue(ex.getMessage().contains("Audience must not be in the form of a role or group reference"),
                        ex.getMessage());
            }
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestAudienceIgnoredWithoutFullArn() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey)
                        + "&audience=https://my-service.athenz.io");

        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            // without full_arn, the custom audience is ignored and the domain name is used
            assertEquals(claimSet.getAudience().get(0), "coretech");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }
    }

    @Test
    public void testProcessJAGTokenExchangeRequestRoleInAudClaim() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        // scope restricted to a single role so role_in_aud_claim produces domain:role
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:role.writers", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey)
                        + "&role_in_aud_claim=true&full_arn=true&audience=coretech.oidc");

        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            // with role_in_aud_claim=true and a single accessible role, audience is domain:roleName
            assertEquals(claimSet.getAudience().get(0), "coretech.oidc:coretech:role.writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }
    }

    @Test
    public void testPostAccessTokenRequestRoleInAudClaim() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        // request a single role with role_in_aud_claim=true; audience becomes domain:roleName
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:role.writers&role_in_aud_claim=true");
        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(resp.getAccess_token());
            assertTrue(signedJWT.verify(verifier));

            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            assertEquals(claimSet.getAudience().get(0), "coretech:writers");
        } catch (ParseException ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestUserDomainTimeout() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(PROP_USER_DOMAIN, "user_domain");
        System.setProperty(ZTSConsts.ZTS_PROP_JAG_TOKEN_USER_MAX_TIMEOUT, "500");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        // principal domain "user_domain" matches userDomain so user max timeout applies
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey));

        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());
        assertTrue(resp.getExpires_in() > 0);
        assertTrue(resp.getExpires_in() <= 500);

        System.clearProperty(PROP_USER_DOMAIN);
        System.clearProperty(ZTSConsts.ZTS_PROP_JAG_TOKEN_USER_MAX_TIMEOUT);
    }

    @Test
    public void testProcessJAGTokenExchangeRequestServiceDomainTimeout() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(ZTSConsts.ZTS_PROP_JAG_TOKEN_SERVICE_MAX_TIMEOUT, "600");

        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        // principalDomain "user_domain" != userDomain "user" so service max timeout applies
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey));

        assertNotNull(resp);
        assertNotNull(resp.getAccess_token());
        assertTrue(resp.getExpires_in() > 0);
        assertTrue(resp.getExpires_in() <= 600);

        System.clearProperty(ZTSConsts.ZTS_PROP_JAG_TOKEN_SERVICE_MAX_TIMEOUT);
    }

    @DataProvider(name = "jagTokenExchangeCases")
    public Object[][] jagTokenExchangeCases() {

        final String W_USER = "user_domain.user";
        final String WR_USER = "user_domain.user1";
        final String W = "coretech:role.writers";
        final String R = "coretech:role.readers";
        final String W_R = "coretech:role.writers coretech:role.readers";

        
        return new Object[][] {
            // { gotUser, gotJAGScope, gotRequestedScope, wantScope, wantErrorCode, wantErrorMessage }
            { W_USER, W, null, null, 0, null },
            { W_USER, W, "", null, 0, null },
            { W_USER, W, W, null, 0, null },
            { W_USER, W, W_R, null, 400, "Invalid request: requested scope is not a subset of assertion scope" },
            { W_USER, W, R, null, 400, "Invalid request: requested scope is not a subset of assertion scope" },

            { W_USER, W_R, null, W, 0, null },
            { W_USER, W_R, "", W, 0, null },
            { W_USER, W_R, W, null, 0, null },
            { W_USER, W_R, W_R, W, 0, null },
            { W_USER, W_R, R, null, 403, "principal user_domain.user is not included in the requested role(s) in domain coretech" },

            { W_USER, R, null, null, 403, "principal user_domain.user is not included in the requested role(s) in domain coretech" },
            { W_USER, R, "", null, 403, "principal user_domain.user is not included in the requested role(s) in domain coretech" },
            { W_USER, R, W, null, 400, "Invalid request: requested scope is not a subset of assertion scope" },
            { W_USER, R, W_R, null, 400, "Invalid request: requested scope is not a subset of assertion scope" },
            { W_USER, R, R, null, 403, "principal user_domain.user is not included in the requested role(s) in domain coretech" },

            { WR_USER, W, null, null, 0, null },
            { WR_USER, W, "", null, 0, null },
            { WR_USER, W, W, null, 0, null },
            { WR_USER, W, W_R, null, 400, "Invalid request: requested scope is not a subset of assertion scope" },
            { WR_USER, W, R, null, 400, "Invalid request: requested scope is not a subset of assertion scope" },

            { WR_USER, W_R, null, null, 0, null },
            { WR_USER, W_R, "", null, 0, null },
            { WR_USER, W_R, W, null, 0, null },
            { WR_USER, W_R, W_R, null, 0, null },
            { WR_USER, W_R, R, null, 0, null },

            { WR_USER, R, null, null, 0, null },
            { WR_USER, R, "", null, 0, null },
            { WR_USER, R, W, null, 400, "Invalid request: requested scope is not a subset of assertion scope" },
            { WR_USER, R, W_R, null, 400, "Invalid request: requested scope is not a subset of assertion scope" },
            { WR_USER, R, R, null, 0, null },

            // edge cases:
            { W_USER, null, null, null, 400, "Invalid jag assertion - missing scope" }, // no scope in jag assertion
            { W_USER, "  ", null, null, 400, "Invalid jag assertion - missing scope" }, // white spaces in jag assertion
            { W_USER, W, "  ", null, 0, null }, // white spaces in requested scope acts the same as empty requested scope
        };
    }

    @Test(dataProvider = "jagTokenExchangeCases")
    public void testProcessJAGTokenExchangeRequest(
            String gotUser,
            String gotJAGScope,
            String gotRequestedScope,
            String wantScope,
            int wantErrorCode,
            String wantErrorMessage) {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token with specific role
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", gotUser, "coretech.jwt",
                gotJAGScope, ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        StringBuilder requestBody = new StringBuilder(
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer"
                        + "&assertion=" + jagToken
                        + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                        + "&client_assertion=" + createClientAssertionToken(privateKey));

        if (gotRequestedScope != null) {
            requestBody.append("&scope=").append(gotRequestedScope);
        }

        try {
            AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context, requestBody.toString());

            if (wantErrorCode != 0) {
                fail("Expected error code " + wantErrorCode + " but request succeeded");
            }

            assertNotNull(resp);
            assertEquals(resp.getScope(), wantScope);
            assertNotNull(resp.getAccess_token());

        } catch (ResourceException ex) {
            if (wantErrorCode == 0) {
                fail("Expected success but got error: " + ex.getMessage());
            }

            assertEquals(ex.getCode(), wantErrorCode);
            if (!ex.getMessage().contains(wantErrorMessage)) {
                fail("Want error: " + wantErrorMessage + ", Got error: " + ex.getMessage());
            }
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestAuthorizedService() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ((SimplePrincipal) principal).setAuthorizedService("coretech.authorized-service");
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                            + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                            + "&client_assertion=" + createClientAssertionToken(privateKey));
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Authorized service principal forbidden for jag token exchange"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestInvalidAssertion() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=invalid-token"
                    + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                    + "&client_assertion=" + createClientAssertionToken(privateKey));
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("Invalid assertion token"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestInvalidAudience() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token with invalid audience
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", "https://invalid.audience.com", expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                    + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                    + "&client_assertion=" + createClientAssertionToken(privateKey));
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("Unknown jag assertion audience"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestInvalidClientId() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token with different client_id than authenticating principal
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "different.client",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                    + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                    + "&client_assertion=" + createClientAssertionToken(privateKey));
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("Invalid jag assertion client_id"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestMissingSubject() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token without subject
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                    + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                    + "&client_assertion=" + createClientAssertionToken(privateKey));
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
            assertTrue(ex.getMessage().contains("Invalid jag assertion - missing subject"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestInvalidDomain() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token with invalid domain name (contains invalid characters)
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "invalid@domain:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                    + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                    + "&client_assertion=" + createClientAssertionToken(privateKey));
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 400);
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestDomainNotFound() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token with non-existent domain
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "nonexistentdomain:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                    + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                    + "&client_assertion=" + createClientAssertionToken(privateKey));
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 404);
            assertTrue(ex.getMessage().contains("No such domain"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestNoAccessibleRoles() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token for user with no role access
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.noaccess", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        try {
            ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                    + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                    + "&client_assertion=" + createClientAssertionToken(privateKey));
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), 403);
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestMultipleRolesScopeResponse() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token for user with access to multiple roles
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user1", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                + "&client_assertion=" + createClientAssertionToken(privateKey));

        assertNotNull(resp);
        assertNotNull(resp.getScope());
        // Should return all roles user has access to
        assertTrue(resp.getScope().contains("coretech:role."));
        assertNotNull(resp.getAccess_token());

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenExchangeRequestRoleMismatch() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Create JAG token requesting specific roles but user has access to different set
        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user1", "coretech.jwt",
                "coretech:role.writers coretech:role.admin", ztsImpl.ztsOAuthIssuer, expiryTime);

        HttpServletRequest servletRequest = Mockito.mock(HttpServletRequest.class);
        Mockito.when(servletRequest.isSecure()).thenReturn(true);
        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                + "&client_assertion=" + createClientAssertionToken(privateKey));

        assertNotNull(resp);
        assertNotNull(resp.getScope());
        // Should return scope response since requested != returned
        assertTrue(resp.getScope().contains("coretech:role."));
        assertNotNull(resp.getAccess_token());

        cloudStore.close();
    }

    private String createClientAssertionToken(PrivateKey privateKey) {
        try {
            JWSSigner signer = JwtsHelper.getJWSSigner(privateKey);
            long now = System.currentTimeMillis() / 1000;
            JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                    .subject("coretech.jwt")
                    .issueTime(Date.from(Instant.ofEpochSecond(now)))
                    .expirationTime(Date.from(Instant.ofEpochSecond(now + 3600)))
                    .issuer("coretech.jwt")
                    .audience(zts.ztsOAuthIssuer)
                    .build();

            SignedJWT signedJWT = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("0").build(), claimsSet);
            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (JOSEException ex) {
            fail("Failed to create client assertion token: " + ex.getMessage());
            return null;
        }
    }

    private String createIdToken(PrivateKey privateKey, String keyId, String subject,
            String audience, long expiryTime, String preferredEmail, String athenzCode)  {
        try {
            JWSSigner signer = JwtsHelper.getJWSSigner(privateKey);
            long now = System.currentTimeMillis() / 1000;
            JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                    .subject(subject)
                    .issueTime(Date.from(Instant.ofEpochSecond(now)))
                    .expirationTime(Date.from(Instant.ofEpochSecond(expiryTime)))
                    .issuer("https://athenz.io:4443/zts/v1")
                    .audience(audience)
                    .claim("ver", 1)
                    .claim("auth_time", now);
            if (preferredEmail != null) {
                builder.claim("preferred_email", preferredEmail);
            }
            if (athenzCode != null) {
                builder.claim("athenz_code", athenzCode);
            }
            JWTClaimsSet claimsSet = builder.build();
            SignedJWT signedJWT = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256)
                            .keyID(keyId)
                            .build(),
                    claimsSet);
            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (JOSEException ex) {
            fail("Failed to create ID token: " + ex.getMessage());
            return null;
        }
    }
    private String createIdToken(PrivateKey privateKey, String keyId, String subject, 
                String audience, long expiryTime) {
        return createIdToken(privateKey, keyId, subject, audience, expiryTime, null, null);
    }

    private ConfigurableJWTProcessor<SecurityContext> createIDTokenProcessor() {
        final String jwksUri = Objects.requireNonNull(classLoader.getResource("jwt_jwks.json")).toString();
        JwtsSigningKeyResolver resolver = new JwtsSigningKeyResolver(jwksUri, null, null, true);

        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
        jwtProcessor.setJWSTypeVerifier(JwtsHelper.JWT_TYPE_VERIFIER);
        jwtProcessor.setJWSKeySelector(new JWSVerificationKeySelector<>(JwtsHelper.JWS_SUPPORTED_ALGORITHMS,
                resolver.getKeySource()));
        return jwtProcessor;
    }

    @Test
    public void testProcessJAGTokenIssueRequestSuccess() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create domain with roles and policies
        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Add JAG exchange authorization policy
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Create a subject token for user_domain.user with audience as proxy-user1
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user", 
                "user_domain.proxy-user1", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers";

        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, tokenRequest);

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "N_A");
        assertEquals(response.getIssued_token_type(), "urn:ietf:params:oauth:token-type:id-jag");
        assertTrue(response.getExpires_in() > 0);

        // Verify the access token claims
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "https://athenz.io");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOpenIDIssuer);
            assertEquals(claimSet.getStringClaim("client_id"), "user_domain.proxy-user1");
            
            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "coretech:role.writers");
            
            // Check that the token type header is JAG
            assertEquals(signedJWT.getHeader().getType().toString(), "oauth-id-jag+jwt");
        } catch (Exception ex) {
            fail(ex.getMessage());
        }
        
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestMultipleDomains() throws JOSEException {
        AccessTokenScope.setMaxDomains(2);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_private.pem");

        store.processSignedDomain(createSignedDomain("coretech", "weather", "storage", true), false);
        store.processSignedDomain(createSignedDomain("weather", "coretech", "storage", true), false);
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");
        addJAGExchangePolicy("weather", "user_domain.proxy-user1", "readers");
        addTokenSourceExchangePolicy("coretech", "weather", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("weather", "coretech", "user_domain.proxy-user1", "readers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user1",
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        final String jagIssueRequest =
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=" + ztsImpl.ztsOAuthIssuer
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers weather:role.readers";

        Mockito.clearInvocations(mockServletRequest);
        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, jagIssueRequest);

        assertNotNull(response);
        assertEquals(response.getScope(), "coretech:role.writers weather:role.readers");
        Mockito.verify((RsrcCtxWrapper) context).setRequestDomain(Mockito.argThat(
                domain -> "coretech".equals(domain) || "weather".equals(domain)));

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        try {
            SignedJWT signedJWT = SignedJWT.parse(response.getAccess_token());
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertEquals(claimSet.getAudience().get(0), ztsImpl.ztsOAuthIssuer);
            assertEquals(claimSet.getStringClaim(AccessToken.CLAIM_SCOPE_STD),
                    "coretech:role.writers weather:role.readers");
            assertEquals(claimSet.getStringListClaim(AccessToken.CLAIM_SCOPE),
                    Arrays.asList("coretech:role.writers", "weather:role.readers"));
            assertEquals(signedJWT.getHeader().getType().toString(), "oauth-id-jag+jwt");

            String issueLog = lastAccessLogQuery();
            assertTrue(issueLog.contains("token_operation=id_jag_issue"));
            assertTrue(issueLog.contains("client=user_domain.proxy-user1"));
            assertTrue(issueLog.contains("token_subject=user_domain.user1"));
            assertTrue(issueLog.contains("subject=user_domain.user1"));
            assertTrue(issueLog.contains("jag_jti=" + claimSet.getJWTID()));
            assertFalse(issueLog.contains("access_token_jti="));
            assertFalse(issueLog.contains(subjectToken));
            assertFalse(issueLog.contains(response.getAccess_token()));

            ztsImpl.tokenConfigOptions.setJwtJAGProcessor(
                    createTokenProcessor(serverPrivateKey, JwtsHelper.JWT_JAG_TYPE_VERIFIER));
            final String jagExchangeRequest =
                    "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer"
                    + "&assertion=" + response.getAccess_token();

            Mockito.clearInvocations(mockServletRequest);
            AccessTokenResponse selectedScopeResponse = ztsImpl.postAccessTokenRequest(context,
                    jagExchangeRequest + "&scope=weather:role.readers");
            SignedJWT selectedScopeToken = SignedJWT.parse(selectedScopeResponse.getAccess_token());
            assertTrue(selectedScopeToken.verify(verifier));
            JWTClaimsSet selectedScopeClaims = selectedScopeToken.getJWTClaimsSet();
            String exchangeLog = lastAccessLogQuery();
            assertTrue(exchangeLog.contains("token_operation=id_jag_exchange"));
            assertTrue(exchangeLog.contains("client=user_domain.proxy-user1"));
            assertTrue(exchangeLog.contains("token_subject=user_domain.user1"));
            assertTrue(exchangeLog.contains("subject=user_domain.user1"));
            assertTrue(exchangeLog.contains("jag_jti=" + claimSet.getJWTID()));
            assertTrue(exchangeLog.contains("access_token_jti=" + selectedScopeClaims.getJWTID()));
            assertNotEquals(selectedScopeClaims.getJWTID(), claimSet.getJWTID());
            assertFalse(exchangeLog.contains(response.getAccess_token()));
            assertFalse(exchangeLog.contains(selectedScopeResponse.getAccess_token()));
            assertEquals(selectedScopeClaims.getAudience().get(0), "weather");
            assertEquals(selectedScopeClaims.getStringClaim(AccessToken.CLAIM_SCOPE_STD), "readers");
            assertEquals(selectedScopeClaims.getStringListClaim(AccessToken.CLAIM_SCOPE),
                    Collections.singletonList("readers"));

            AccessTokenResponse allScopesResponse = ztsImpl.postAccessTokenRequest(context,
                    jagExchangeRequest + "&audience=coretech");
            assertEquals(allScopesResponse.getScope(), "writers weather:role.readers");
            SignedJWT allScopesToken = SignedJWT.parse(allScopesResponse.getAccess_token());
            assertTrue(allScopesToken.verify(verifier));
            JWTClaimsSet allScopesClaims = allScopesToken.getJWTClaimsSet();
            assertEquals(allScopesClaims.getAudience().get(0), "coretech");
            assertEquals(allScopesClaims.getStringClaim(AccessToken.CLAIM_SCOPE_STD),
                    "writers weather:role.readers");
            assertEquals(allScopesClaims.getStringListClaim(AccessToken.CLAIM_SCOPE),
                    Arrays.asList("writers", "weather:role.readers"));

            AccessTokenResponse fullArnResponse = ztsImpl.postAccessTokenRequest(context,
                    jagExchangeRequest + "&audience=coretech&full_arn=true");
            assertEquals(fullArnResponse.getScope(),
                    "coretech:role.writers weather:role.readers");
            SignedJWT fullArnToken = SignedJWT.parse(fullArnResponse.getAccess_token());
            assertTrue(fullArnToken.verify(verifier));
            JWTClaimsSet fullArnClaims = fullArnToken.getJWTClaimsSet();
            assertEquals(fullArnClaims.getAudience().get(0), "coretech");
            assertEquals(fullArnClaims.getStringClaim(AccessToken.CLAIM_SCOPE_STD),
                    "coretech:role.writers weather:role.readers");
            assertEquals(fullArnClaims.getStringListClaim(AccessToken.CLAIM_SCOPE),
                    Arrays.asList("coretech:role.writers", "weather:role.readers"));
            assertFalse(fullArnClaims.getStringListClaim(AccessToken.CLAIM_SCOPE)
                    .contains("weather:role.weather:role.readers"));

            ztsImpl.tokenConfigOptions.setPublicKeyProvider(
                    getServerPublicKeyProvider(serverPrivateKey.getKey()));
            ztsImpl.tokenConfigOptions.setJwtIDTProcessor(
                    createTokenProcessor(serverPrivateKey, JwtsHelper.JWT_TYPE_VERIFIER));
            AccessTokenResponse downstreamResponse = ztsImpl.postAccessTokenRequest(context,
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                    + "&subject_token=" + allScopesResponse.getAccess_token()
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                    + "&audience=weather");
            assertEquals(downstreamResponse.getScope(), "weather:role.readers");
            SignedJWT downstreamToken = SignedJWT.parse(downstreamResponse.getAccess_token());
            assertTrue(downstreamToken.verify(verifier));
            JWTClaimsSet downstreamClaims = downstreamToken.getJWTClaimsSet();
            assertEquals(downstreamClaims.getAudience().get(0), "weather");
            assertEquals(downstreamClaims.getStringClaim(AccessToken.CLAIM_SCOPE_STD), "readers");
            assertEquals(downstreamClaims.getStringListClaim(AccessToken.CLAIM_SCOPE),
                    Collections.singletonList("readers"));

            Mockito.clearInvocations(mockServletRequest);
            try {
                ztsImpl.postAccessTokenRequest(context, jagExchangeRequest);
                fail();
            } catch (ResourceException ex) {
                assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
                assertTrue(ex.getMessage().contains("Multiple scope domains require an audience"));
            }
            String failedExchangeLog = lastAccessLogQuery();
            assertTrue(failedExchangeLog.contains("token_operation=id_jag_exchange"));
            assertTrue(failedExchangeLog.contains("jag_jti=" + claimSet.getJWTID()));
            assertFalse(failedExchangeLog.contains("access_token_jti="));

            String longJti = claimSet.getJWTID() + "&access_token_jti=forged" + "x".repeat(300);
            SignedJWT longJtiJag = new SignedJWT(signedJWT.getHeader(),
                    new JWTClaimsSet.Builder(claimSet).jwtID(longJti).build());
            longJtiJag.sign(JwtsHelper.getJWSSigner(serverPrivateKey.getKey()));
            Mockito.clearInvocations(mockServletRequest);
            try {
                ztsImpl.postAccessTokenRequest(context, jagExchangeRequest.replace(
                        response.getAccess_token(), longJtiJag.serialize()));
                fail();
            } catch (ResourceException ex) {
                assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            }
            String longJtiLog = lastAccessLogQuery();
            String loggedJti = Arrays.stream(longJtiLog.split("&"))
                    .filter(param -> param.startsWith("jag_jti="))
                    .findFirst().orElseThrow().substring("jag_jti=".length());
            assertTrue(loggedJti.length() <= 256);
            assertTrue(loggedJti.startsWith(claimSet.getJWTID()));
            assertTrue(loggedJti.endsWith("...%5Btruncated%5D"));
            assertFalse(longJtiLog.contains("&access_token_jti=forged"));
            assertFalse(longJtiLog.contains("access_token_jti="));

            try {
                ztsImpl.postAccessTokenRequest(context, jagExchangeRequest + "&audience=storage");
                fail();
            } catch (ResourceException ex) {
                assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
                assertTrue(ex.getMessage().contains("Audience domain must be one of the scope domains"));
            }
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestMultipleDomainsRequiresAccessInEachDomain() {
        AccessTokenScope.setMaxDomains(2);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_private.pem");

        store.processSignedDomain(createSignedDomain("coretech", "weather", "storage", true), false);
        store.processSignedDomain(createSignedDomain("weather", "coretech", "storage", true), false);
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");
        addJAGExchangePolicy("weather", "user_domain.proxy-user1", "readers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user",
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers weather:role.readers",
                tokenConfigOptions);

        try {
            ztsImpl.processJAGTokenIssueRequest(context, principal, accessTokenRequest,
                    "user_domain", "postAccessTokenRequest");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestScopeMissingRoles() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());

        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create domain with roles and policies
        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Add JAG exchange authorization policy
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Create a subject token for user_domain.user with audience as proxy-user1
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user",
                "user_domain.proxy-user1", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:domain";

        try {
            ztsImpl.postAccessTokenRequest(context, tokenRequest);
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("Scope value does not contain any roles"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestNotAuthorized() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create domain with roles and policies
        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Add JAG exchange authorization policy
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Create a subject token for user_domain.user with audience as proxy-user1
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user1",
                "user_domain.proxy-user1", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers coretech:role.readers";

        Mockito.clearInvocations(mockServletRequest);
        try {
            ztsImpl.postAccessTokenRequest(context, tokenRequest);
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Principal not authorized for token exchange for the requested role"));
        }
        String failedIssueLog = lastAccessLogQuery();
        assertTrue(failedIssueLog.contains("token_operation=id_jag_issue"));
        assertTrue(failedIssueLog.contains("client=user_domain.proxy-user1"));
        assertTrue(failedIssueLog.contains("token_subject=user_domain.user1"));
        assertFalse(failedIssueLog.contains("jag_jti="));

        // now let's add a authorization policy for readers
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "readers");

        // now it should work
        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, tokenRequest);
        assertNotNull(response);

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestAuthorizedService() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create domain with roles and policies
        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Add JAG exchange authorization policy
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Create a subject token for user_domain.user with audience as proxy-user1
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user",
                "user_domain.proxy-user1", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ((SimplePrincipal) principal).setAuthorizedService("coretech.authorized-service");
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers";

        try {
            ztsImpl.postAccessTokenRequest(context, tokenRequest);
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Authorized service principal forbidden for jag request"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestInvalidSubject() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        // Create request with invalid subject token
        try {
            TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

            AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=invalid.jwt.token&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=coretech:role.writers",
                    tokenConfigOptions);

            ztsImpl.processJAGTokenIssueRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for invalid subject token");
        } catch (IllegalArgumentException ex) {
            assertTrue(ex.getMessage().contains("Invalid subject token"));
        }
        
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestWrongAudience() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Create subject token with wrong audience
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user", 
                "wrong.audience", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        try {
            TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
            AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=coretech:role.writers",
                    tokenConfigOptions);

            ztsImpl.processJAGTokenIssueRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for wrong audience");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("Invalid subject token audience"));
        }
        
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestWithUserCertPublicClientAudience() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.userDomain = "user_domain";
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        addJAGExchangeRolePolicy("coretech", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user",
                "public.client", expiryTime);

        SimplePrincipal principal = (SimplePrincipal) SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        principal.setX509Certificate(Mockito.mock(X509Certificate.class));
        ResourceContext context = createResourceContext(principal);

        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers";

        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, tokenRequest);
        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getIssued_token_type(), ZTSConsts.OAUTH_TOKEN_TYPE_JAG);
        assertEquals(response.getScope(), "coretech:role.writers");

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(response.getAccess_token());
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "https://athenz.io");
            assertEquals(claimSet.getStringClaim("client_id"), "user_domain.user");

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes, Collections.singletonList("coretech:role.writers"));
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @DataProvider(name = "userCertPublicClientAudienceFailureCases")
    public Object[][] userCertPublicClientAudienceFailureCases() {
        return new Object[][] {
                { "user_domain.user1", "public.client", true },
                { "user_domain.user", "public.client", false },
                { "user_domain.user", "", true },
        };
    }

    @Test(dataProvider = "userCertPublicClientAudienceFailureCases")
    public void testProcessJAGTokenIssueRequestWithUserCertPublicClientAudienceFailure(
            String subject, String tokenAudience, boolean includeUserCert) {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        try {
            ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
            ztsImpl.userDomain = "user_domain";
            ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

            System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                    "src/test/resources/unit_test_zts_private.pem");

            SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
            store.processSignedDomain(signedDomain, false);

            addJAGExchangeRolePolicy("coretech", "writers");

            final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
            PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

            long expiryTime = System.currentTimeMillis() / 1000 + 3600;
            String subjectToken = createIdToken(privateKey, "0", subject, tokenAudience, expiryTime);

            SimplePrincipal principal = (SimplePrincipal) SimplePrincipal.create("user_domain", "user",
                    "v=U1;d=user_domain;n=user;s=signature", 0, null);
            assertNotNull(principal);
            if (includeUserCert) {
                principal.setX509Certificate(Mockito.mock(X509Certificate.class));
            }
            ResourceContext context = createResourceContext(principal);

            final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=coretech:role.writers";

            try {
                ztsImpl.postAccessTokenRequest(context, tokenRequest);
                fail("Expected ResourceException for invalid public client audience binding");
            } catch (ResourceException ex) {
                assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
                assertTrue(ex.getMessage().contains("Invalid subject token audience"));
            }
        } finally {
            cloudStore.close();
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestEmptyScope() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user", 
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        try {
            new AccessTokenRequest(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken  + "&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token",
                    tokenConfigOptions);
            fail("Expected IllegalArgumentException for empty scope");
        } catch (IllegalArgumentException ex) {
            assertTrue(ex.getMessage().contains("Invalid request: no scope provided"));
        }

        try {
            AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken  + "&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=openid",
                    tokenConfigOptions);

            ztsImpl.processJAGTokenIssueRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for empty scope");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("No domains in scope"));
        }
        
        cloudStore.close();
    }

    private TokenConfigOptions createTokenConfigOptions(ZTSImpl ztsImpl) {
        TokenConfigOptions tokenConfigOptions = new TokenConfigOptions();
        tokenConfigOptions.setPublicKeyProvider(null);
        tokenConfigOptions.setOauth2Issuers(Set.of("ztsImpl.ztsOAuthIssuer"));
        tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());
        tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        return tokenConfigOptions;
    }

    @Test
    public void testProcessJAGTokenIssueRequestDomainNotFound() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user", 
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        try {
            AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=nonexistent:role.writers",
                    tokenConfigOptions);

            ztsImpl.processJAGTokenIssueRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for domain not found");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.NOT_FOUND);
            assertTrue(ex.getMessage().contains("No such domain"));
        }
        
        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenJAGExchangeSubjectNoAccess() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Create subject token for user who doesn't have access to the role
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.nouser", 
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        try {
            AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=coretech:role.writers",
                    tokenConfigOptions);

            ztsImpl.processJAGTokenIssueRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for subject no access");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
        }
        
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestPrincipalNotAuthorized() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Don't add JAG exchange authorization policy

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user", 
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        try {
            AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=coretech:role.writers",
                    tokenConfigOptions);

            ztsImpl.processJAGTokenIssueRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for principal not authorized");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Principal not authorized for token exchange"));
        }
        
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestPartialAccess() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // The principal is authorized only for the role that the subject can access
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Subject has access to writers but not readers
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user", 
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        // Request both roles but subject only has access to one
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers coretech:role.readers",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processJAGTokenIssueRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");
        assertNotNull(response);

        // verify the response contains a single scope in the response

        assertEquals(response.getScope(), "coretech:role.writers");
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestMultipleRoles() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "readers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // user_domain.user1 is a member of both writers and readers roles
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user1", 
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers coretech:role.readers",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processJAGTokenIssueRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());

        // Verify the access token has both roles
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
        
        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 2);
            assertTrue(scopes.contains("coretech:role.writers"));
            assertTrue(scopes.contains("coretech:role.readers"));
        } catch (Exception ex) {
            fail(ex.getMessage());
        }
        
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestWithExpiryTime() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user", 
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        // Request with specific expiry time
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers"
                + "&expires_in=600",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processJAGTokenIssueRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertEquals(Integer.valueOf(600), response.getExpires_in());
        
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestInvalidRoleName() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user", 
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        try {
            // Use invalid role name with special characters
            AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=coretech:role.invalid@role",
                    tokenConfigOptions);

            ztsImpl.processJAGTokenIssueRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for invalid role name");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
        }
        
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestInvalidDomainName() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user", 
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);

        try {
            // Use invalid domain name
            AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                    "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                    + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                    + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                    + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                    + "&scope=invalid@domain:role.writers",
                    tokenConfigOptions);

            ztsImpl.processJAGTokenIssueRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for invalid domain name");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
        }
        
        cloudStore.close();
    }

    private void addJAGExchangePolicy(String domainName, String principalName, String roleName) {
        DataCache data = store.getDataCache(domainName);
        if (data == null) {
            return;
        }

        // Add the zts.jag_exchange action to the role
        DomainData domainData = data.getDomainData();
        
        // Create a new policy for JAG exchange
        Policy jagPolicy = new Policy();
        jagPolicy.setName(generatePolicyName(domainName, "jag_exchange_" + roleName));
        
        Assertion assertion = new Assertion();
        assertion.setRole(generateRoleName(domainName, roleName));
        assertion.setResource(domainName + ":role." + roleName);
        assertion.setAction("zts.jag_exchange");
        assertion.setEffect(com.yahoo.athenz.zms.AssertionEffect.ALLOW);
        
        List<Assertion> assertions = new ArrayList<>();
        assertions.add(assertion);
        jagPolicy.setAssertions(assertions);
        
        // Add the policy to domain policies
        SignedPolicies signedPolicies = domainData.getPolicies();
        DomainPolicies domainPolicies = signedPolicies.getContents();
        List<Policy> policies = new ArrayList<>(domainPolicies.getPolicies());
        policies.add(jagPolicy);
        domainPolicies.setPolicies(policies);
        
        // Re-sign the policies
        signedPolicies.setContents(domainPolicies);
        signedPolicies.setSignature(Crypto.sign(SignUtils.asCanonicalString(domainPolicies), privateKey));
        
        domainData.setPolicies(signedPolicies);
        
        // Update the data cache
        store.processSignedDomain(new SignedDomain()
                .setDomain(domainData)
                .setSignature(Crypto.sign(SignUtils.asCanonicalString(domainData), privateKey))
                .setKeyId("0"), false);
        
        // Also need to add a policy that allows the principal to perform the exchange
        // This is typically done through ZMS, but for testing we need to add it
        Policy principalPolicy = new Policy();
        principalPolicy.setName(generatePolicyName(domainName, "jag_exchange_principal_" + roleName));
        
        // Create a role for the principal
        Role principalRole = new Role();
        principalRole.setName(generateRoleName(domainName, "jag_exchanger_" + roleName));
        List<RoleMember> principalMembers = new ArrayList<>();
        principalMembers.add(new RoleMember().setMemberName(principalName));
        principalRole.setRoleMembers(principalMembers);
        
        // Add role to domain
        List<Role> roles = new ArrayList<>(domainData.getRoles());
        roles.add(principalRole);
        domainData.setRoles(roles);
        
        Assertion principalAssertion = new Assertion();
        principalAssertion.setRole(generateRoleName(domainName, "jag_exchanger_" + roleName));
        principalAssertion.setResource(domainName + ":role." + roleName);
        principalAssertion.setAction("zts.jag_exchange");
        principalAssertion.setEffect(com.yahoo.athenz.zms.AssertionEffect.ALLOW);
        
        List<Assertion> principalAssertions = new ArrayList<>();
        principalAssertions.add(principalAssertion);
        principalPolicy.setAssertions(principalAssertions);
        
        policies.add(principalPolicy);
        domainPolicies.setPolicies(policies);
        
        signedPolicies.setContents(domainPolicies);
        signedPolicies.setSignature(Crypto.sign(SignUtils.asCanonicalString(domainPolicies), privateKey));
        
        domainData.setPolicies(signedPolicies);
        
        // Update the data cache again
        store.processSignedDomain(new SignedDomain()
                .setDomain(domainData)
                .setSignature(Crypto.sign(SignUtils.asCanonicalString(domainData), privateKey))
                .setKeyId("0"), false);
    }

    private void addJAGExchangeRolePolicy(String domainName, String roleName) {
        DataCache data = store.getDataCache(domainName);
        if (data == null) {
            return;
        }

        DomainData domainData = data.getDomainData();

        Policy jagPolicy = new Policy();
        jagPolicy.setName(generatePolicyName(domainName, "jag_exchange_" + roleName));

        Assertion assertion = new Assertion();
        assertion.setRole(generateRoleName(domainName, roleName));
        assertion.setResource(domainName + ":role." + roleName);
        assertion.setAction("zts.jag_exchange");
        assertion.setEffect(com.yahoo.athenz.zms.AssertionEffect.ALLOW);

        List<Assertion> assertions = new ArrayList<>();
        assertions.add(assertion);
        jagPolicy.setAssertions(assertions);

        SignedPolicies signedPolicies = domainData.getPolicies();
        DomainPolicies domainPolicies = signedPolicies.getContents();
        List<Policy> policies = new ArrayList<>(domainPolicies.getPolicies());
        policies.add(jagPolicy);
        domainPolicies.setPolicies(policies);

        signedPolicies.setContents(domainPolicies);
        signedPolicies.setSignature(Crypto.sign(SignUtils.asCanonicalString(domainPolicies), privateKey));
        domainData.setPolicies(signedPolicies);

        store.processSignedDomain(new SignedDomain()
                .setDomain(domainData)
                .setSignature(Crypto.sign(SignUtils.asCanonicalString(domainData), privateKey))
                .setKeyId("0"), false);
    }

    @Test
    public void testProcessJAGTokenIssueRequestSuccessWithExternalProvider() throws JOSEException, ParseException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(ZTSConsts.ZTS_PROP_PROVIDER_CONFIG_FILE, "src/test/resources/provider.config.json");

        TokenExchangeIdentityProvider provider = new TokenExchangeIdentityProvider() {
            @Override
            public String getTokenIdentity(OAuth2Token token) {
                return "user_domain.user";
            }

            @Override
            public String getTokenAudience(OAuth2Token token) {
                return token.getAudience();
            }

            @Override
            public List<String> getTokenExchangeClaims() {
                return List.of("preferred_email", "athenz_code");
            }
        };

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.providerConfigManager.putProvider("https://athenz.io:4443/zts/v1", provider);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create domain with roles and policies
        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Add JAG exchange authorization policy
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Create a subject token for a0001 with audience as proxy-user1
        // a0001 is an external identity mapped to user_domain.user

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "a0001", "user_domain.proxy-user1",
                expiryTime, "john.doe@athenz.io", "athenz-code");

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers";

        Mockito.clearInvocations(mockServletRequest);
        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, tokenRequest);

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "N_A");
        assertEquals(response.getIssued_token_type(), "urn:ietf:params:oauth:token-type:id-jag");
        assertTrue(response.getExpires_in() > 0);

        // Verify the access token claims
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "https://athenz.io");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOpenIDIssuer);
            assertEquals(claimSet.getStringClaim("client_id"), "user_domain.proxy-user1");
            assertEquals(claimSet.getStringClaim("preferred_email"), "john.doe@athenz.io");
            assertEquals(claimSet.getStringClaim("athenz_code"), "athenz-code");

            String issueLog = lastAccessLogQuery();
            assertTrue(issueLog.contains("token_subject=a0001"));
            assertTrue(issueLog.contains("subject=user_domain.user"));
            assertTrue(issueLog.contains("jag_jti=" + claimSet.getJWTID()));

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "coretech:role.writers");

            // Check that the token type header is JAG
            assertEquals(signedJWT.getHeader().getType().toString(), "oauth-id-jag+jwt");
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        String subjectWithQueryDelimiter = createIdToken(privateKey, "0", "a0001&jag_jti=forged",
                "user_domain.proxy-user1", expiryTime);
        Mockito.clearInvocations(mockServletRequest);
        ztsImpl.postAccessTokenRequest(context, tokenRequest.replace(subjectToken, subjectWithQueryDelimiter));
        String encodedIssueLog = lastAccessLogQuery();
        assertTrue(encodedIssueLog.contains("token_subject=a0001%26jag_jti%3Dforged"));
        assertTrue(encodedIssueLog.contains("subject=user_domain.user"));
        assertFalse(encodedIssueLog.contains("&jag_jti=forged"));

        String longSubject = "a0001&jag_jti=forged" + "\u6f22".repeat(300);
        String longSubjectToken = createIdToken(privateKey, "0", longSubject,
                "user_domain.proxy-user1", expiryTime);
        Mockito.clearInvocations(mockServletRequest);
        AccessTokenResponse longSubjectResponse = ztsImpl.postAccessTokenRequest(context,
                tokenRequest.replace(subjectToken, longSubjectToken));
        String longSubjectLog = lastAccessLogQuery();
        String loggedSubject = Arrays.stream(longSubjectLog.split("&"))
                .filter(param -> param.startsWith("token_subject="))
                .findFirst().orElseThrow().substring("token_subject=".length());
        assertTrue(loggedSubject.length() <= 256);
        assertTrue(loggedSubject.endsWith("...%5Btruncated%5D"));
        String decodedSubject = URLDecoder.decode(loggedSubject, StandardCharsets.UTF_8);
        assertTrue(decodedSubject.startsWith("a0001&jag_jti=forged"));
        assertFalse(decodedSubject.contains("\uFFFD"));
        String issuedJti = SignedJWT.parse(longSubjectResponse.getAccess_token()).getJWTClaimsSet().getJWTID();
        assertTrue(longSubjectLog.contains("jag_jti=" + issuedJti));
        assertFalse(longSubjectLog.contains("access_token_jti="));

        cloudStore.close();

        System.clearProperty(ZTSConsts.ZTS_PROP_PROVIDER_CONFIG_FILE);

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestFailureWithExternalProvider() throws JOSEException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        TokenExchangeIdentityProvider provider = new TokenExchangeIdentityProvider() {
            @Override
            public String getTokenIdentity(OAuth2Token token) {
                return null;
            }

            @Override
            public String getTokenAudience(OAuth2Token token) {
                return token.getAudience();
            }

            @Override
            public List<String> getTokenExchangeClaims() {
                return Collections.emptyList();
            }
        };

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.providerConfigManager.putProvider("https://athenz.io:4443/zts/v1", provider);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create domain with roles and policies
        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Add JAG exchange authorization policy
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Create a subject token for a0001 with audience as proxy-user1
        // a0001 is an external identity mapped to user_domain.user

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "a0001",
                "user_domain.proxy-user1", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers";

        try {
            ztsImpl.postAccessTokenRequest(context, tokenRequest);
            fail("Expected ResourceException for invalid identity from provider");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("Invalid subject token - missing subject"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestMissingSubjectWithMultipleDomains() throws JOSEException {

        AccessTokenScope.setMaxDomains(2);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_at_private.pem");

        TokenExchangeIdentityProvider provider = new TokenExchangeIdentityProvider() {
            @Override
            public String getTokenIdentity(OAuth2Token token) {
                return null;
            }

            @Override
            public String getTokenAudience(OAuth2Token token) {
                return token.getAudience();
            }

            @Override
            public List<String> getTokenExchangeClaims() {
                return Collections.emptyList();
            }
        };

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = Mockito.spy(new ZTSImpl(cloudStore, store));
        ztsImpl.providerConfigManager.putProvider("https://athenz.io:4443/zts/v1", provider);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY,
                "src/test/resources/unit_test_zts_private.pem");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "a0001",
                "user_domain.proxy-user1", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers weather:role.readers";

        try {
            ztsImpl.postAccessTokenRequest(context, tokenRequest);
            fail("Expected ResourceException for invalid identity from provider");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("Invalid subject token - missing subject"));
        }

        Mockito.verify(ztsImpl).requestError(
                Mockito.eq("Invalid subject token - missing subject"),
                Mockito.isNull(),
                Mockito.argThat(domain -> "coretech".equals(domain) || "weather".equals(domain)),
                Mockito.eq("user_domain"));
        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestSuccessWithServiceClientId() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        // set back to our zts rsa private key
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create domain with roles and policies
        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // Add JAG exchange authorization policy
        addJAGExchangePolicy("coretech", "coretech.backup", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);

        // Create a subject token for user_domain.user with audience as proxy-user1
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectToken = createIdToken(privateKey, "0", "user_domain.user",
                "client-id-001", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("coretech", "backup",
                "v=U1;d=coretech;n=backup;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);

        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + subjectToken + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers";

        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, tokenRequest);

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "N_A");
        assertEquals(response.getIssued_token_type(), "urn:ietf:params:oauth:token-type:id-jag");
        assertTrue(response.getExpires_in() > 0);

        // Verify the access token claims
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "https://athenz.io");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOpenIDIssuer);
            assertEquals(claimSet.getStringClaim("client_id"), "coretech.backup");

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "coretech:role.writers");

            // Check that the token type header is JAG
            assertEquals(signedJWT.getHeader().getType().toString(), "oauth-id-jag+jwt");
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testGenerateScopeResponseEmptyRoles() {
        Set<String> roles = new HashSet<>();
        String domainName = "testdomain";
        
        String result = zts.generateScopeResponse(roles, domainName, false);
        assertEquals(result, "");
        
        result = zts.generateScopeResponse(roles, domainName, true);
        assertEquals(result, "openid");
    }

    @Test
    public void testGenerateScopeResponseSingleRole() {
        Set<String> roles = new HashSet<>();
        roles.add("admin");
        String domainName = "testdomain";
        
        String result = zts.generateScopeResponse(roles, domainName, false);
        assertEquals(result, "testdomain:role.admin");
        
        result = zts.generateScopeResponse(roles, domainName, true);
        assertEquals(result, "testdomain:role.admin openid");
    }

    @Test
    public void testGenerateScopeResponseMultipleRoles() {
        Set<String> roles = new HashSet<>();
        roles.add("admin");
        roles.add("writer");
        roles.add("reader");
        String domainName = "testdomain";
        
        String result = zts.generateScopeResponse(roles, domainName, false);
        // Order may vary due to HashSet, so we check that all roles are present
        assertTrue(result.contains("testdomain:role.admin"));
        assertTrue(result.contains("testdomain:role.writer"));
        assertTrue(result.contains("testdomain:role.reader"));
        // Should not contain openid
        assertFalse(result.contains("openid"));
        // Should have 2 spaces (one between each role)
        long spaceCount = result.chars().filter(ch -> ch == ' ').count();
        assertEquals(spaceCount, 2);
        
        result = zts.generateScopeResponse(roles, domainName, true);
        assertTrue(result.contains("testdomain:role.admin"));
        assertTrue(result.contains("testdomain:role.writer"));
        assertTrue(result.contains("testdomain:role.reader"));
        assertTrue(result.contains("openid"));
        // Should have 3 spaces (one between each role and one before openid)
        spaceCount = result.chars().filter(ch -> ch == ' ').count();
        assertEquals(spaceCount, 3);
    }

    @Test
    public void testGenerateScopeResponseWithSpecialCharacters() {
        Set<String> roles = new HashSet<>();
        roles.add("role-with-dash");
        roles.add("role_with_underscore");
        String domainName = "test-domain";
        
        String result = zts.generateScopeResponse(roles, domainName, false);
        assertTrue(result.contains("test-domain:role.role-with-dash"));
        assertTrue(result.contains("test-domain:role.role_with_underscore"));
        
        result = zts.generateScopeResponse(roles, domainName, true);
        assertTrue(result.contains("test-domain:role.role-with-dash"));
        assertTrue(result.contains("test-domain:role.role_with_underscore"));
        assertTrue(result.contains("openid"));
    }

    @Test
    public void testGenerateScopeResponseNullDomain() {
        Set<String> roles = new HashSet<>();
        roles.add("admin");

        String result = zts.generateScopeResponse(roles, null, false);
        assertEquals(result, "null:role.admin");
    }

    @Test
    public void testGenerateAccessTokenScopeListMultipleDomains() {

        Map<String, Set<String>> rolesByDomain = new HashMap<>();
        rolesByDomain.put("mcp-hub", new HashSet<>(Arrays.asList("api-mcp-accessor")));
        rolesByDomain.put("api", new HashSet<>(Arrays.asList("docs-getter")));
        rolesByDomain.put("weather", new HashSet<>(Arrays.asList("reader")));

        List<String> scopes = zts.generateAccessTokenScopeList(rolesByDomain, "mcp-hub");

        assertEquals(scopes, Arrays.asList(
            "api:role.docs-getter",
            "api-mcp-accessor",
            "weather:role.reader"
        ));

        assertEquals(
            zts.generateScopeResponse(scopes, false),
            "api:role.docs-getter api-mcp-accessor weather:role.reader"
        );

        assertEquals(
            zts.generateScopeResponse(scopes, true),
            "api:role.docs-getter api-mcp-accessor weather:role.reader openid"
        );
        assertEquals(zts.generateScopeResponse(Collections.emptyList(), true), "openid");
    }

    @Test
    public void testSubjectTokenHasRequestedRolesWithFullyQualifiedScopes() {
        Set<String> subjectScopes = new HashSet<>(Arrays.asList(
                "api-mcp-accessor",
                "api:role.docs-getter",
                "weather:role.reader",
                "openid"
        ));

        assertTrue(zts.subjectTokenHasRequestedRoles(
                subjectScopes, "mcp-hub", "api", new String[] { "docs-getter" }));
        assertFalse(zts.subjectTokenHasRequestedRoles(
                subjectScopes, "mcp-hub", "api", new String[] { "admin" }));
        assertTrue(zts.subjectTokenHasRequestedRoles(
                subjectScopes, "mcp-hub", "mcp-hub", new String[] { "api-mcp-accessor" }));
        assertFalse(zts.subjectTokenHasRequestedRoles(
                subjectScopes, "mcp-hub", "api", new String[] { "api-mcp-accessor" }));
        assertTrue(zts.subjectTokenHasRequestedRoles(
                subjectScopes, "mcp-hub", "api", new String[] { "docs-getter" }));
    }

    @Test
    public void testGetSubjectTokenRolesForDomainFullyQualifiedScopes() {
        Set<String> subjectScopes = new HashSet<>(Arrays.asList(
                "api-mcp-accessor",
                "api:role.docs-getter",
                "api:role.",
                "weather:role.reader",
                "openid"
        ));

        String[] apiRoles = zts.getSubjectTokenRolesForDomain(subjectScopes, "mcp-hub", "api");
        assertEquals(apiRoles.length, 1);
        assertEquals(apiRoles[0], "docs-getter");

        String[] sourceRoles = zts.getSubjectTokenRolesForDomain(subjectScopes, "mcp-hub", "mcp-hub");
        assertEquals(sourceRoles.length, 1);
        assertEquals(sourceRoles[0], "api-mcp-accessor");
    }

    @Test
    public void testGetSubjectTokenRolesForDomainSimpleRoleDoesNotCrossDomains() {
        Set<String> subjectScopes = new HashSet<>(Arrays.asList("docs-getter"));

        String[] roles = zts.getSubjectTokenRolesForDomain(subjectScopes, "mcp-hub", "api");
        assertEquals(roles.length, 0);
    }

    @Test
    public void testTokenExchangeRequestedRolesNullScopeClaim() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn(null);
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNull(result);
    }

    @Test
    public void testTokenExchangeRequestedRolesMissingAudience() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";

        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("admin writer");
        Mockito.when(accessTokenRequest.getScope()).thenReturn("testdomain:role.admin");

        assertNull(zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName));
    }

    @Test
    public void testTokenExchangeRequestedRolesEmptyScopeInRequest() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("admin writer");
        Mockito.when(accessTokenRequest.getScope()).thenReturn("");
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        assertEquals(result.length, 2);
        // Order may vary, so check both roles are present
        Set<String> resultSet = new HashSet<>(Arrays.asList(result));
        assertTrue(resultSet.contains("admin"));
        assertTrue(resultSet.contains("writer"));
    }

    @Test
    public void testTokenExchangeRequestedRolesNullScopeInRequest() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("admin writer");
        Mockito.when(accessTokenRequest.getScope()).thenReturn(null);
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        assertEquals(result.length, 2);
        Set<String> resultSet = new HashSet<>(Arrays.asList(result));
        assertTrue(resultSet.contains("admin"));
        assertTrue(resultSet.contains("writer"));
    }

    @Test
    public void testTokenExchangeRequestedRolesTrimSubjectTokenScope() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";

        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn(" admin  writer ");
        Mockito.when(accessTokenRequest.getScope()).thenReturn("testdomain:role.admin");

        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        assertEquals(result.length, 1);
        assertEquals(result[0], "admin");
    }

    @Test
    public void testTokenExchangeRequestedRolesValidSubset() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        // Subject token has: admin, writer, reader
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("admin writer reader");
        // Request only: admin, writer (subset)
        Mockito.when(accessTokenRequest.getScope()).thenReturn("testdomain:role.admin testdomain:role.writer");
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        assertEquals(result.length, 2);
        Set<String> resultSet = new HashSet<>(Arrays.asList(result));
        assertTrue(resultSet.contains("admin"));
        assertTrue(resultSet.contains("writer"));
        assertFalse(resultSet.contains("reader"));
    }

    @Test
    public void testTokenExchangeRequestedRolesExactMatch() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("admin writer");
        Mockito.when(accessTokenRequest.getScope()).thenReturn("testdomain:role.admin testdomain:role.writer");
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        assertEquals(result.length, 2);
        Set<String> resultSet = new HashSet<>(Arrays.asList(result));
        assertTrue(resultSet.contains("admin"));
        assertTrue(resultSet.contains("writer"));
    }

    @Test
    public void testTokenExchangeRequestedRolesNotSubset() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        // Subject token has: admin, writer
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("admin writer");
        // Request: admin, writer, reader (not a subset)
        Mockito.when(accessTokenRequest.getScope()).thenReturn("testdomain:role.admin testdomain:role.writer testdomain:role.reader");
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNull(result);
    }

    @Test
    public void testTokenExchangeRequestedRolesDomainMismatch() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("admin");
        // Request domain is different
        Mockito.when(accessTokenRequest.getScope()).thenReturn("otherdomain:role.admin");
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNull(result);
    }

    @Test
    public void testTokenExchangeRequestedRolesCrossDomainScope() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "api";

        Mockito.when(subjectToken.getAudience()).thenReturn("mcp-hub");
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD))
                .thenReturn("api-mcp-accessor api:role.docs-getter");
        Mockito.when(accessTokenRequest.getScope()).thenReturn("api:role.docs-getter");

        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        assertEquals(result.length, 1);
        assertEquals(result[0], "docs-getter");
    }

    @Test
    public void testTokenExchangeRequestedRolesFromSubjectTokenScope() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);

        Mockito.when(accessTokenRequest.getScope()).thenReturn(null);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD))
                .thenReturn("api-mcp-accessor api:role.docs-getter openid");
        Mockito.when(subjectToken.getAudience()).thenReturn("mcp-hub");

        String[] requestedRoles = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, "api");
        assertNotNull(requestedRoles);
        assertEquals(requestedRoles.length, 1);
        assertEquals(requestedRoles[0], "docs-getter");
    }

    @Test
    public void testTokenExchangeRequestedRolesFromSubjectTokenScopeNoTargetRoles() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);

        Mockito.when(accessTokenRequest.getScope()).thenReturn(null);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD))
                .thenReturn("api-mcp-accessor weather:role.reader openid");
        Mockito.when(subjectToken.getAudience()).thenReturn("mcp-hub");

        String[] requestedRoles = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, "api");
        assertNull(requestedRoles);
    }

    @Test
    public void testTokenExchangeRequestedRolesExplicitScopeNoTargetRolesInSubjectToken() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);

        Mockito.when(accessTokenRequest.getScope()).thenReturn("api:domain");
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD))
                .thenReturn("api-mcp-accessor weather:role.reader openid");
        Mockito.when(subjectToken.getAudience()).thenReturn("mcp-hub");

        String[] requestedRoles = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, "api");
        assertNull(requestedRoles);
    }

    @Test
    public void testTokenExchangeRequestedRolesIgnoresNonRoleScopes() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "api";

        Mockito.when(subjectToken.getAudience()).thenReturn("api");
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD))
                .thenReturn("openid api:service.backend api:role.docs-getter");
        Mockito.when(accessTokenRequest.getScope()).thenReturn("api:domain");

        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        assertEquals(result.length, 1);
        assertEquals(result[0], "docs-getter");
    }

    @Test
    public void testTokenExchangeRequestedRolesSimpleRoleCannotCrossDomains() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "api";

        Mockito.when(subjectToken.getAudience()).thenReturn("mcp-hub");
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("docs-getter");
        Mockito.when(accessTokenRequest.getScope()).thenReturn("api:role.docs-getter");

        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNull(result);
    }

    @Test
    public void testTokenExchangeRequestedRolesNoScopeDoesNotInferCrossDomainRole() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);

        Mockito.when(subjectToken.getAudience()).thenReturn("mcp-hub");
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("docs-getter");
        Mockito.when(accessTokenRequest.getScope()).thenReturn(null);

        assertNull(zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, "api"));
    }

    @Test
    public void testTokenExchangeRequestedRolesNoRequestedRoles() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("admin writer");
        // Request has domain scope but no specific roles
        Mockito.when(accessTokenRequest.getScope()).thenReturn("testdomain:domain");
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        // Should return all roles from subject token
        assertEquals(result.length, 2);
        Set<String> resultSet = new HashSet<>(Arrays.asList(result));
        assertTrue(resultSet.contains("admin"));
        assertTrue(resultSet.contains("writer"));
    }

    @Test
    public void testTokenExchangeRequestedRolesSingleRole() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("admin writer");
        Mockito.when(accessTokenRequest.getScope()).thenReturn("testdomain:role.admin");
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        assertEquals(result.length, 1);
        assertEquals(result[0], "admin");
    }

    @Test
    public void testTokenExchangeRequestedRolesEmptySubjectTokenScope() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn("");
        Mockito.when(accessTokenRequest.getScope()).thenReturn("testdomain:role.admin");
        
        assertNull(zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName));
    }

    @Test
    public void testTokenExchangeRequestedRolesScopeClaimAsString() {
        AccessTokenRequest accessTokenRequest = Mockito.mock(AccessTokenRequest.class);
        OAuth2Token subjectToken = Mockito.mock(OAuth2Token.class);
        String requestDomainName = "testdomain";
        
        // Test that toString() is called on the scope claim
        Object scopeClaim = "testdomain:role.admin testdomain:role.writer";
        Mockito.when(subjectToken.getAudience()).thenReturn(requestDomainName);
        Mockito.when(subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD)).thenReturn(scopeClaim);
        Mockito.when(accessTokenRequest.getScope()).thenReturn("");
        
        String[] result = zts.tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        assertNotNull(result);
        assertEquals(result.length, 2);
        Set<String> resultSet = new HashSet<>(Arrays.asList(result));
        assertTrue(resultSet.contains("admin"));
        assertTrue(resultSet.contains("writer"));
    }

    private String createAccessToken(PrivateKey privateKey, final String keyId, final String subject,
                final String audience, List<String> roles, final String mayActSubject, final String actSubject,
                long expiryTime) {
        return createAccessToken(privateKey, keyId, subject, audience, roles, mayActSubject, actSubject,
                expiryTime, null);
    }

    private String createAccessToken(PrivateKey privateKey, final String keyId, final String subject,
                final String audience, List<String> roles, final String mayActSubject, final String actSubject,
                long expiryTime, final String spiffe) {
        try {
            AccessToken accessToken = new AccessToken();
            accessToken.setVersion(1);
            accessToken.setJwtId(UUID.randomUUID().toString());
            accessToken.setAudience(audience);
            accessToken.setSubject(subject);
            long iat = System.currentTimeMillis() / 1000;
            accessToken.setIssueTime(iat);
            accessToken.setAuthTime(iat);
            accessToken.setExpiryTime(expiryTime);
            accessToken.setUserId(subject);
            accessToken.setClientId(subject);
            accessToken.setIssuer("https://athenz.io:4443/zts/v1");
            accessToken.setScope(roles != null ? roles : new ArrayList<>());
            if (mayActSubject != null) {
                accessToken.setMayActEntry("sub", mayActSubject);
            }
            if (actSubject != null) {
                accessToken.setActEntry("sub", actSubject);
            }
            if (spiffe != null) {
                accessToken.setCustomClaim("spiffe", spiffe);
            }
            ServerPrivateKey serverPrivateKey = new ServerPrivateKey(privateKey, keyId);
            
            return accessToken.getSignedToken(serverPrivateKey.getKey(), serverPrivateKey.getId(), 
                    serverPrivateKey.getAlgorithm());
        } catch (Exception ex) {
            fail("Failed to create AccessToken: " + ex.getMessage());
            return null;
        }
    }

    // Helper method to create a signed OAuth2Token for actor token
    private String createActorToken(PrivateKey privateKey, String keyId, String subject,
                String audience, long expiryTime) {
        return createActorToken(privateKey, keyId, subject, audience, expiryTime, null);
    }

    private String createActorToken(PrivateKey privateKey, String keyId, String subject,
                String audience, long expiryTime, Map<String, Object> confirm) {
        try {
            JWSSigner signer = JwtsHelper.getJWSSigner(privateKey);
            long now = System.currentTimeMillis() / 1000;
            JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                    .subject(subject)
                    .issueTime(Date.from(Instant.ofEpochSecond(now)))
                    .expirationTime(Date.from(Instant.ofEpochSecond(expiryTime)))
                    .issuer("https://athenz.io:4443/zts/v1")
                    .audience(audience)
                    .claim("ver", 1)
                    .claim("auth_time", now)
                    .claim("cnf", confirm)
                    .build();
            SignedJWT signedJWT = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256)
                            .keyID(keyId)
                            .build(),
                    claimsSet);
            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (JOSEException ex) {
            fail("Failed to create actor token: " + ex.getMessage());
            return null;
        }
    }

    // Helper method to add token target exchange policy
    private void addTokenTargetExchangePolicy(String targetDomainName, String sourceDomainName, 
            String principalName, String roleName) {
        DataCache data = store.getDataCache(targetDomainName);
        if (data == null) {
            return;
        }

        DomainData domainData = data.getDomainData();
        SignedPolicies signedPolicies = domainData.getPolicies();
        DomainPolicies domainPolicies = signedPolicies.getContents();
        List<Policy> policies = new ArrayList<>(domainPolicies.getPolicies());

        // Create a policy that allows the principal to perform token target exchange
        Policy exchangePolicy = new Policy();
        exchangePolicy.setName(generatePolicyName(targetDomainName, "token_target_exchange_" + roleName));

        Assertion assertion = new Assertion();
        assertion.setResource(targetDomainName + ":" + ResourceUtils.roleResourceName(sourceDomainName, roleName));
        assertion.setAction(ZTSConsts.ZTS_ACTION_TOKEN_TARGET_EXCHANGE);
        assertion.setEffect(com.yahoo.athenz.zms.AssertionEffect.ALLOW);

        // Create a role for the principal
        Role principalRole = new Role();
        principalRole.setName(generateRoleName(targetDomainName, "token_exchanger_" + roleName));
        List<RoleMember> principalMembers = new ArrayList<>();
        principalMembers.add(new RoleMember().setMemberName(principalName));
        principalRole.setRoleMembers(principalMembers);

        // Add role to domain if it doesn't exist
        List<Role> roles = new ArrayList<>(domainData.getRoles());
        boolean roleExists = roles.stream().anyMatch(r -> r.getName().equals(principalRole.getName()));
        if (!roleExists) {
            roles.add(principalRole);
            domainData.setRoles(roles);
        }

        assertion.setRole(generateRoleName(targetDomainName, "token_exchanger_" + roleName));

        List<Assertion> assertions = new ArrayList<>();
        assertions.add(assertion);
        exchangePolicy.setAssertions(assertions);
        policies.add(exchangePolicy);

        domainPolicies.setPolicies(policies);
        signedPolicies.setContents(domainPolicies);
        signedPolicies.setSignature(Crypto.sign(SignUtils.asCanonicalString(domainPolicies), privateKey));

        domainData.setPolicies(signedPolicies);

        // Update the data cache
        store.processSignedDomain(new SignedDomain()
                .setDomain(domainData)
                .setSignature(Crypto.sign(SignUtils.asCanonicalString(domainData), privateKey))
                .setKeyId("0"), false);
    }

    @Test
    public void testProcessAccessTokenDelegationRequestTargetExchangeRequiresSourceDomain()
            throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        // This grants targetdomain:targetdomain:role.writers, but the source token audience
        // is sourcedomain, so it must not authorize sourcedomain -> targetdomain exchange.
        addTokenTargetExchangePolicy("targetdomain", "targetdomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1",
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenDelegationRequest(context, principal,
                    accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for not authorized");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Principal not authorized for token exchange"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestSuccess() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create source domain
        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        // Create target domain
        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        // Add token target exchange policy
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        // Create subject token (AccessToken) with target-domain roles and source-domain audience
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        // Create actor token (OAuth2Token)
        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "targetdomain", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenDelegationRequest(context, principal,
                accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "Bearer");
        assertTrue(response.getExpires_in() > 0);
        assertEquals(response.getScope(), "targetdomain:role.writers");

        // Verify the access token
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "targetdomain");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");

            // not expecting `may_act` claim with "actor" not defined:
            assertNull(claimSet.getJSONObjectClaim("may_act"));
            assertNull(claimSet.getJSONObjectClaim("cnf"));
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenExchangeDelegationRequestSuccess() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create source domain
        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        // Create target domain
        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        // Add token target exchange policy
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        // Create subject token with the explicit target-domain role.
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        // Create actor token (OAuth2Token)
        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1",
                "targetdomain", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        ztsImpl.tokenConfigOptions = tokenConfigOptions;

        final String requestBody = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                        + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&subject_token=" + subjectTokenStr
                        + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&actor_token=" + actorTokenStr
                        + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&audience=targetdomain"
                        + "&scope=targetdomain:role.writers";

        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, requestBody);

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "Bearer");
        assertTrue(response.getExpires_in() > 0);
        assertEquals(response.getScope(), "targetdomain:role.writers");

        // Verify the access token
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "targetdomain");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");

            Map actMap = (Map) claimSet.getClaim("act");
            assertNotNull(actMap);
            assertEquals(actMap.get("sub"), "user_domain.proxy-user1");

        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenExchangeDelegationRequestSuccessWithSpiffeClaim() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create source domain
        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        // Create target domain
        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        // Add token target exchange policy
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        // Create subject token with the explicit target-domain role.
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        final String spiffeId = "spiffe://user_domain/sa/user";
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime, spiffeId);

        // Create actor token (OAuth2Token)
        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1",
                "targetdomain", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        ztsImpl.tokenConfigOptions = tokenConfigOptions;

        final String requestBody = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                        + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&subject_token=" + subjectTokenStr
                        + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&actor_token=" + actorTokenStr
                        + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&audience=targetdomain"
                        + "&scope=targetdomain:role.writers";

        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, requestBody);

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "Bearer");
        assertTrue(response.getExpires_in() > 0);
        assertEquals(response.getScope(), "targetdomain:role.writers");

        // Verify the access token
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "targetdomain");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);
            assertEquals(claimSet.getStringClaim("spiffe"), spiffeId);

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenExchangeDelegationRequestSpiffeClaimMismatch() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime,
                "spiffe://sourcedomain/sa/weather");

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1",
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        ztsImpl.tokenConfigOptions = tokenConfigOptions;

        final String requestBody = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                        + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&subject_token=" + subjectTokenStr
                        + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&actor_token=" + actorTokenStr
                        + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&audience=targetdomain"
                        + "&scope=targetdomain:role.writers";

        try {
            ztsImpl.postAccessTokenRequest(context, requestBody);
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("SPIFFE ID does not match authenticated principal"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenExchangeDelegationRequestSuccessMultipleActors() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create source domain
        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        // Create target domain
        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        // Add token target exchange policy
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        // Create subject token with the explicit target-domain role.
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", "athenz.actor", expiryTime);

        // Create actor token (OAuth2Token)
        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1",
                "targetdomain", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        ztsImpl.tokenConfigOptions = tokenConfigOptions;

        final String requestBody = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers";

        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, requestBody);

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "Bearer");
        assertTrue(response.getExpires_in() > 0);
        assertEquals(response.getScope(), "targetdomain:role.writers");

        // Verify the access token
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "targetdomain");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");

            Map actMap = (Map) claimSet.getClaim("act");
            assertNotNull(actMap);
            assertEquals(actMap.get("sub"), "user_domain.proxy-user1");
            Map subActMap = (Map) actMap.get("act");
            assertNotNull(subActMap);
            assertEquals(subActMap.get("sub"), "athenz.actor");

            // not expecting `may_act` claim with "actor" not defined:
            assertNull(claimSet.getJSONObjectClaim("may_act"));

        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenExchangeDelegationRequestWithMayActSuccess() throws IOException, JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create source domain
        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        // Create target domain
        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token target exchange policy
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        // Create subject token with the explicit target-domain role.
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        // Create actor token (OAuth2Token)
        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1",
                "targetdomain", expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        
        // Bind the delegated access token to the mTLS-authenticated principal.
        ((SimplePrincipal) principal).setX509Certificate(loadMtlsTokenSpecCertificate());
        
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        ztsImpl.tokenConfigOptions = tokenConfigOptions;

        // Add actor=athenz.next-actor to request may_act
        final String requestBody = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                        + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&subject_token=" + subjectTokenStr
                        + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&actor_token=" + actorTokenStr
                        + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&audience=targetdomain"
                        + "&scope=targetdomain:role.writers"
                        + "&actor=athenz.next-actor"
                        + "&proxy_principal_spiffe_uris=" + PROXY_PRINCIPAL_SPIFFE_URIS;

        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, requestBody);

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "Bearer");
        assertTrue(response.getExpires_in() > 0);
        assertEquals(response.getScope(), "targetdomain:role.writers");

        // Verify the access token
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "targetdomain");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");

            // Verify act claim is constructed
            Map actMap = (Map) claimSet.getClaim("act");
            assertNotNull(actMap);
            assertEquals(actMap.get("sub"), "user_domain.proxy-user1");

            // Verify may_act claim is constructed correctly
            Map mayActMap = (Map) claimSet.getClaim("may_act");
            assertNotNull(mayActMap);
            assertEquals(mayActMap.get("sub"), "athenz.next-actor");

            Map<String, Object> cnfClaim = claimSet.getJSONObjectClaim("cnf");
            assertNotNull(cnfClaim);
            assertEquals(cnfClaim.get("x5t#S256"), MTLS_TOKEN_SPEC_CERT_HASH);
            assertEquals(cnfClaim.get("proxy-principals#spiffe"), EXPECTED_PROXY_PRINCIPAL_SPIFFE_URIS);

        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenExchangeDelegationRequestWithProxyPrincipalsNoCertificate() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1",
                "targetdomain", expiryTime);

        // principal is not authenticated with a certificate so the token
        // must not be certificate bound but must still include the
        // requested proxy principals in the confirmation claim

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        ztsImpl.tokenConfigOptions = tokenConfigOptions;

        final String requestBody = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                        + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&subject_token=" + subjectTokenStr
                        + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&actor_token=" + actorTokenStr
                        + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&audience=targetdomain"
                        + "&scope=targetdomain:role.writers"
                        + "&proxy_principal_spiffe_uris=" + PROXY_PRINCIPAL_SPIFFE_URIS;

        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, requestBody);

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "Bearer");
        assertEquals(response.getScope(), "targetdomain:role.writers");

        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "targetdomain");

            Map actMap = (Map) claimSet.getClaim("act");
            assertNotNull(actMap);
            assertEquals(actMap.get("sub"), "user_domain.proxy-user1");

            Map<String, Object> cnfClaim = claimSet.getJSONObjectClaim("cnf");
            assertNotNull(cnfClaim);
            assertNull(cnfClaim.get("x5t#S256"));
            assertEquals(cnfClaim.get("proxy-principals#spiffe"), EXPECTED_PROXY_PRINCIPAL_SPIFFE_URIS);

        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestPrincipalMismatch() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, "user_domain.different-user", null, expiryTime);

        // Actor token has different subject than principal
        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.different-user", 
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenDelegationRequest(context, principal,
                    accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for principal mismatch");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Request principal does not match actor token principal"));
        }

        cloudStore.close();
    }

    private AccessTokenResponse processDPoPActorTokenDelegation(Map<String, Object> actorConfirm,
            final String requestJkt) {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);
        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        PrivateKey privateKey = Crypto.loadPrivateKey(new File("./src/test/resources/unit_test_zts_private_ec.pem"));
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", List.of("targetdomain:role.writers"), "user_domain.proxy-user1", null, expiryTime);
        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1",
                "targetdomain", expiryTime, actorConfirm);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(getServerPublicKeyProvider(privateKey));
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);
        accessTokenRequest.setDPoPJwkThumbprint(requestJkt);

        try {
            return ztsImpl.processAccessTokenDelegationRequest(createResourceContext(principal), principal,
                    accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");
        } finally {
            cloudStore.close();
        }
    }

    @Test
    public void testProcessAccessTokenDelegationRequestDPoPBoundActorTokenWithoutProof() {

        try {
            processDPoPActorTokenDelegation(Map.of("jkt", "actor-key-jkt"), null);
            fail("DPoP-bound actor token must not be accepted without a proof");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("DPoP proof key does not match actor token cnf.jkt"));
        }
    }

    @Test
    public void testProcessAccessTokenDelegationRequestDPoPBoundActorTokenOtherKey() {

        try {
            processDPoPActorTokenDelegation(Map.of("jkt", "actor-key-jkt"), "attacker-key-jkt");
            fail("DPoP-bound actor token must not be accepted with a proof from another key");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("DPoP proof key does not match actor token cnf.jkt"));
        }
    }

    @Test
    public void testProcessAccessTokenDelegationRequestDPoPBoundActorTokenMatchingProof() throws Exception {

        AccessTokenResponse response = processDPoPActorTokenDelegation(Map.of("jkt", "actor-key-jkt"), "actor-key-jkt");

        assertEquals(response.getToken_type(), "DPoP");
        JWTClaimsSet claimSet = SignedJWT.parse(response.getAccess_token()).getJWTClaimsSet();
        assertEquals(claimSet.getJSONObjectClaim("cnf").get("jkt"), "actor-key-jkt");
    }

    @Test
    public void testProcessAccessTokenDelegationRequestCertBoundActorTokenNoProof() {

        try {
            processDPoPActorTokenDelegation(Map.of("x5t#S256", "cert-hash"), null);
            fail("certificate-bound actor token must not be accepted without the certificate");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Client certificate does not match actor token cnf.x5t#S256"));
        }
    }

    @Test
    public void testProcessAccessTokenDelegationRequestTargetDomainNotFound() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "nonexistentdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=nonexistentdomain"
                + "&scope=nonexistentdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenDelegationRequest(context, principal,
                    accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for target domain not found");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.NOT_FOUND);
            assertTrue(ex.getMessage().contains("No such target domain"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestSourceDomainNotFound() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        // Subject token has audience pointing to non-existent source domain
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "nonexistentdomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenDelegationRequest(context, principal,
                    accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for source domain not found");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.NOT_FOUND);
            assertTrue(ex.getMessage().contains("No such source domain"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestInvalidScope() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        // The simple role belongs only to the source-domain audience.
        List<String> subjectRoles = List.of("writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        // The subject is a target-domain writer, but that role was not delegated by the subject token.
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenDelegationRequest(context, principal,
                    accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for invalid scope");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("Invalid scope for token exchange"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestNoAccessibleRoles() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Remove user_domain.user from writers role in targetdomain to test no accessible roles
        DataCache targetData = store.getDataCache("targetdomain");
        DomainData domainData = targetData.getDomainData();
        List<Role> roles = new ArrayList<>(domainData.getRoles());
        for (Role role : roles) {
            if (role.getName().equals("targetdomain:role.writers")) {
                List<RoleMember> members = new ArrayList<>(role.getRoleMembers());
                members.removeIf(m -> m.getMemberName().equals("user_domain.user"));
                role.setRoleMembers(members);
                break;
            }
        }
        domainData.setRoles(roles);
        store.processSignedDomain(new SignedDomain()
                .setDomain(domainData)
                .setSignature(Crypto.sign(SignUtils.asCanonicalString(domainData), privateKey))
                .setKeyId("0"), false);

        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenDelegationRequest(context, principal,
                    accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for no accessible roles");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("user_domain.user") || ex.getMessage().contains("targetdomain"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestNotAuthorizedForExchange() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        // Don't add token target exchange policy - principal won't be authorized

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenDelegationRequest(context, principal,
                    accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for not authorized");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Principal not authorized for token exchange"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestMultipleRoles() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "readers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        // Subject token explicitly delegates both target-domain roles.
        List<String> subjectRoles = Arrays.asList(
                "targetdomain:role.writers", "targetdomain:role.readers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user1", 
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers targetdomain:role.readers",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenDelegationRequest(context, principal,
                accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "Bearer");
        assertTrue(response.getExpires_in() > 0);

        // Verify scope response contains both roles
        String scope = response.getScope();
        assertTrue(scope.contains("targetdomain:role.writers"));
        assertTrue(scope.contains("targetdomain:role.readers"));

        // Verify the access token
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 2);
            assertTrue(scopes.contains("writers"));
            assertTrue(scopes.contains("readers"));
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestWithExpiryTime() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        // Request with specific expiry time
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers"
                + "&expires_in=600",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenDelegationRequest(context, principal,
                accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertEquals(Integer.valueOf(600), response.getExpires_in());

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestWithOpenIDIssuer() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers"
                + "&use_openid_issuer=true",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenDelegationRequest(context, principal,
                accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());

        // Verify the access token uses OpenID issuer
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    KeyStore getServerPublicKeyProvider(final PrivateKey privateKey) {

        PublicKey publicKey = Crypto.extractPublicKey(privateKey);
        final String publicPem = Crypto.convertToPEMFormat(publicKey);

        // implement a new keystore interface that will load
        // the public key for the server from the given file

        return new KeyStore() {
            @Override
            public String getPublicKey(String domain, String service, String keyId) {
                return publicPem;
            }
            @Override
            public PublicKey getServicePublicKey(String domain, String service, String keyId) {
                return publicKey;
            }
        };
    }

    @Test
    public void testProcessAccessTokenDelegationRequestDefaultScope() {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");

        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, "user_domain.proxy-user1", null, expiryTime);

        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1", 
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);

        // Don't specify scope - should default to subject token scope
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenDelegationRequest(context, principal,
                accessTokenRequest.getActorTokenObj(), accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getScope(), "targetdomain:role.writers");

        cloudStore.close();
    }

    // Helper method to add token source exchange policy
    private void addTokenSourceExchangePolicy(String sourceDomainName, String targetDomainName, 
            String principalName) {

        DataCache data = store.getDataCache(sourceDomainName);
        if (data == null) {
            return;
        }

        DomainData domainData = data.getDomainData();
        SignedPolicies signedPolicies = domainData.getPolicies();
        DomainPolicies domainPolicies = signedPolicies.getContents();
        List<Policy> policies = new ArrayList<>(domainPolicies.getPolicies());

        // Create a policy that allows the principal to perform token source exchange
        Policy exchangePolicy = new Policy();
        exchangePolicy.setName(generatePolicyName(targetDomainName, "token_source_exchange"));

        Assertion assertion = new Assertion();
        assertion.setResource(sourceDomainName + ":" + targetDomainName);
        assertion.setAction(ZTSConsts.ZTS_ACTION_TOKEN_SOURCE_EXCHANGE);
        assertion.setEffect(com.yahoo.athenz.zms.AssertionEffect.ALLOW);

        // Create a role for the principal
        Role principalRole = new Role();
        principalRole.setName(generateRoleName(targetDomainName, "token_source_exchanger"));
        List<RoleMember> principalMembers = new ArrayList<>();
        principalMembers.add(new RoleMember().setMemberName(principalName));
        principalRole.setRoleMembers(principalMembers);

        // Add role to domain if it doesn't exist
        List<Role> roles = new ArrayList<>(domainData.getRoles());
        boolean roleExists = roles.stream().anyMatch(r -> r.getName().equals(principalRole.getName()));
        if (!roleExists) {
            roles.add(principalRole);
            domainData.setRoles(roles);
        }

        assertion.setRole(generateRoleName(targetDomainName, "token_source_exchanger"));

        List<Assertion> assertions = new ArrayList<>();
        assertions.add(assertion);
        exchangePolicy.setAssertions(assertions);
        policies.add(exchangePolicy);

        domainPolicies.setPolicies(policies);
        signedPolicies.setContents(domainPolicies);
        signedPolicies.setSignature(Crypto.sign(SignUtils.asCanonicalString(domainPolicies), privateKey));

        domainData.setPolicies(signedPolicies);

        // Update the data cache
        store.processSignedDomain(new SignedDomain()
                .setDomain(domainData)
                .setSignature(Crypto.sign(SignUtils.asCanonicalString(domainData), privateKey))
                .setKeyId("0"), false);
    }

    // Helper method to create subject token for impersonation (no mayAct, no actor)
    private String createSubjectToken(PrivateKey privateKey, final String keyId, final String subject,
                final String audience, List<String> roles, long expiryTime) {
        try {
            AccessToken accessToken = new AccessToken();
            accessToken.setVersion(1);
            accessToken.setJwtId(UUID.randomUUID().toString());
            accessToken.setAudience(audience);
            accessToken.setSubject(subject);
            long iat = System.currentTimeMillis() / 1000;
            accessToken.setIssueTime(iat);
            accessToken.setAuthTime(iat);
            accessToken.setExpiryTime(expiryTime);
            accessToken.setUserId(subject);
            accessToken.setClientId(subject);
            accessToken.setIssuer("https://athenz.io:4443/zts/v1");
            accessToken.setScope(roles != null ? roles : new ArrayList<>());
            ServerPrivateKey serverPrivateKey = new ServerPrivateKey(privateKey, keyId);
            
            return accessToken.getSignedToken(serverPrivateKey.getKey(), serverPrivateKey.getId(), 
                    serverPrivateKey.getAlgorithm());
        } catch (Exception ex) {
            fail("Failed to create SubjectToken: " + ex.getMessage());
            return null;
        }
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSuccess() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // Create source domain
        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        // Create target domain
        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Add token source exchange policy
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        
        // Add token target exchange policy
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        // Load EC private key for creating tokens
        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        // Create subject token (AccessToken) with target-domain roles and source-domain audience
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        // Create principal for proxy-user1 who will request the token exchange
        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "Bearer");
        assertTrue(response.getExpires_in() > 0);
        assertEquals(response.getScope(), "targetdomain:role.writers");

        // Verify the access token
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "targetdomain");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);
            assertEquals(claimSet.getStringClaim("client_id"), "user_domain.proxy-user1");
            assertEquals(claimSet.getStringClaim("uid"), "user_domain.proxy-user1");

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 1);
            assertEquals(scopes.get(0), "writers");
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSuccessDefaultScope() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        
        // Don't specify scope - should default to subject token scope
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getScope(), "targetdomain:role.writers");

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSuccessMultipleRoles() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "readers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = Arrays.asList(
                "targetdomain:role.writers", "targetdomain:role.readers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user1",
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers targetdomain:role.readers",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertTrue(response.getScope().contains("targetdomain:role.writers"));
        assertTrue(response.getScope().contains("targetdomain:role.readers"));

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSuccessWithOpenIDIssuer() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers"
                + "&use_openid_issuer=true",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());

        // Verify the access token uses OpenID issuer
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestTargetDomainNotFound() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=nonexistentdomain"
                + "&scope=nonexistentdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for target domain not found");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.NOT_FOUND);
            assertTrue(ex.getMessage().contains("No such target domain"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSourceDomainNotFound() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        // Subject token has audience set to non-existent source domain
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "nonexistentsource", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for source domain not found");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.NOT_FOUND);
            assertTrue(ex.getMessage().contains("No such source domain"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestInvalidScope() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        // The simple role belongs only to the source-domain audience.
        List<String> subjectRoles = List.of("writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        // The subject is a target-domain writer, but that role was not delegated by the subject token.
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for invalid scope");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("Invalid scope for token exchange"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSubjectNoAccess() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        // Don't add token target exchange policy - principal won't be authorized

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        // Subject token delegates the target role, but the subject principal does not have access to it.
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user5", 
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for subject no access");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("not included in the requested role(s) in domain targetdomain"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestNotAuthorizedForSourceExchange() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        // Don't add token source exchange policy - principal won't be authorized
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for not authorized for source exchange");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Principal not authorized for token impersonation from source domain"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSpiffeClaimMismatch() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, null, null, expiryTime,
                "spiffe://sourcedomain/sa/weather");

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("SPIFFE ID does not match authenticated principal"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSuccessWithSpiffeClaim() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        final String spiffeId = "spiffe://user_domain/sa/user";
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, null, null, expiryTime, spiffeId);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertEquals(response.getToken_type(), "Bearer");
        assertTrue(response.getExpires_in() > 0);
        assertEquals(response.getScope(), "targetdomain:role.writers");

        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(response.getAccess_token());
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertEquals(claimSet.getSubject(), "user_domain.user");
            assertEquals(claimSet.getAudience().get(0), "targetdomain");
            assertEquals(claimSet.getStringClaim("spiffe"), spiffeId);
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestNotAuthorizedForTargetExchange() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        // Don't add token target exchange policy - principal won't be authorized

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for not authorized for target exchange");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Principal not authorized for token exchange for the requested role"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestPartialRoleAccess() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        // Only add target exchange policy for "writers", not "readers"
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = Arrays.asList(
                "targetdomain:role.writers", "targetdomain:role.readers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        // Request both roles but only "writers" is authorized
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers targetdomain:role.readers",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");
        assertEquals(response.getScope(), "targetdomain:role.writers");

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSuccessWithMTLS() throws Exception {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        // Load certificate for mTLS
        Path certPath = Paths.get("src/test/resources/athenz.instanceid.pem");
        String certPem = new String(Files.readAllBytes(certPath));
        X509Certificate cert = Crypto.loadX509Certificate(certPem);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        // Create principal with certificate for mTLS
        SimplePrincipal principal = (SimplePrincipal) SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        principal.setX509Certificate(cert);

        assertNotNull(principal.getX509Certificate());
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());

        // Verify the access token has certificate binding
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            assertNotNull(claimSet.getClaim("cnf"));
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSuccessWithProxyPrincipals() throws Exception {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        // Load certificate for mTLS
        Path certPath = Paths.get("src/test/resources/athenz.instanceid.pem");
        String certPem = new String(Files.readAllBytes(certPath));
        X509Certificate cert = Crypto.loadX509Certificate(certPem);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user", 
                "sourcedomain", subjectRoles, expiryTime);

        // Create principal with certificate for mTLS
        SimplePrincipal principal = (SimplePrincipal) SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);
        principal.setX509Certificate(cert);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        
        // Include proxy principals spiffe URIs in the request string
        AccessTokenRequest accessTokenRequest = getAccessTokenRequest(subjectTokenStr, tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());

        // Verify the access token has proxy principals spiffe URIs
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            Map<String, Object> cnfClaim = claimSet.getJSONObjectClaim("cnf");
            assertNotNull(cnfClaim);
            assertNotNull(cnfClaim.get("x5t#S256"));
            assertEquals(cnfClaim.get("proxy-principals#spiffe"), EXPECTED_PROXY_PRINCIPAL_SPIFFE_URIS);
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestSuccessWithProxyPrincipalsNoCertificate() throws Exception {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user",
                "sourcedomain", subjectRoles, expiryTime);

        // principal is not authenticated with a certificate so the token
        // must not be certificate bound but must still include the
        // requested proxy principals in the confirmation claim

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        assertNotNull(principal);

        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);

        AccessTokenRequest accessTokenRequest = getAccessTokenRequest(subjectTokenStr, tokenConfigOptions);

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                accessTokenRequest, "user_domain", "postAccessTokenRequest");

        assertNotNull(response);
        assertNotNull(response.getAccess_token());

        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();
            Map<String, Object> cnfClaim = claimSet.getJSONObjectClaim("cnf");
            assertNotNull(cnfClaim);
            assertNull(cnfClaim.get("x5t#S256"));
            assertEquals(cnfClaim.get("proxy-principals#spiffe"), EXPECTED_PROXY_PRINCIPAL_SPIFFE_URIS);
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    private static @NonNull AccessTokenRequest getAccessTokenRequest(String subjectTokenStr,
            TokenConfigOptions tokenConfigOptions) {
        String proxyPrincipalsEncoded = "spiffe://athenz.io/sa/proxy1,spiffe://athenz.io/sa/proxy2";
        return new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers"
                + "&proxy_principal_spiffe_uris=" + proxyPrincipalsEncoded,
                tokenConfigOptions);
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestEmptyRoles() {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        // Subject token delegates the target role, but the subject principal does not have access to it.
        List<String> subjectRoles = List.of("targetdomain:role.writers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user5", 
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers",
                tokenConfigOptions);

        try {
            ztsImpl.processAccessTokenImpersonationRequest(context, principal,
                    accessTokenRequest, "user_domain", "postAccessTokenRequest");
            fail("Expected ResourceException for empty roles");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("not included in the requested role(s) in domain targetdomain"));
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenExchangeImpersonationRequestSuccess() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "readers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = Arrays.asList(
                "targetdomain:role.writers", "targetdomain:role.readers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user1",
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ResourceContext context = createResourceContext(principal);

        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        ztsImpl.tokenConfigOptions = tokenConfigOptions;

        final String requestBody = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                        + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&subject_token=" + subjectTokenStr
                        + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                        + "&audience=targetdomain"
                        + "&scope=targetdomain:role.writers targetdomain:role.readers";

        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(context, requestBody);

        assertNotNull(response);
        assertNotNull(response.getAccess_token());
        assertTrue(response.getScope().contains("targetdomain:role.writers"));
        assertTrue(response.getScope().contains("targetdomain:role.readers"));

        // Verify the access token
        String accessTokenStr = response.getAccess_token();
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));

        try {
            SignedJWT signedJWT = SignedJWT.parse(accessTokenStr);
            assertTrue(signedJWT.verify(verifier));
            JWTClaimsSet claimSet = signedJWT.getJWTClaimsSet();

            assertNotNull(claimSet);
            assertNotNull(claimSet.getJWTID());
            assertEquals(claimSet.getSubject(), "user_domain.user1");
            assertEquals(claimSet.getAudience().get(0), "targetdomain");
            assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);

            List<String> scopes = claimSet.getStringListClaim("scp");
            assertNotNull(scopes);
            assertEquals(scopes.size(), 2);
            assertTrue(scopes.contains("writers"));
            assertTrue(scopes.contains("readers"));

            // no actor claim should be present in impersonation token
            assertNull(claimSet.getClaim("act"));
        } catch (Exception ex) {
            fail(ex.getMessage());
        }

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenExchangeAuthorizedService() throws JOSEException {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        SignedDomain sourceDomain = createSignedDomain("sourcedomain", "weather", "storage", true);
        store.processSignedDomain(sourceDomain, false);

        SignedDomain targetDomain = createSignedDomain("targetdomain", "weather", "storage", true);
        store.processSignedDomain(targetDomain, false);

        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "readers");

        final File ecPrivateKey = new File("./src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(ecPrivateKey);
        KeyStore keyStore = getServerPublicKeyProvider(privateKey);

        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        List<String> subjectRoles = Arrays.asList(
                "targetdomain:role.writers", "targetdomain:role.readers");
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user1",
                "sourcedomain", subjectRoles, expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        ((SimplePrincipal) principal).setAuthorizedService("coretech.authorized-service");
        ResourceContext context = createResourceContext(principal);

        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(keyStore);
        ztsImpl.tokenConfigOptions = tokenConfigOptions;

        final String requestBody = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain"
                + "&scope=targetdomain:role.writers targetdomain:role.readers";

        try {
            ztsImpl.postAccessTokenRequest(context, requestBody);
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Authorized service principal forbidden for token exchange"));
        }

        cloudStore.close();
    }

    // DPoP (RFC 9449) bound access token tests

    private KeyPair dpopKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private String dpopProof(KeyPair keyPair, final String htu) {
        return DPoPProof.generate(keyPair.getPrivate(), keyPair.getPublic(), "POST", htu, null, null,
                System.currentTimeMillis() / 1000);
    }

    private ZTSImpl createDPoPZtsImpl(CloudStore cloudStore) {
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        System.setProperty(ZTSConsts.ZTS_PROP_DPOP_ENABLED, "true");
        try {
            return new ZTSImpl(cloudStore, store);
        } finally {
            System.clearProperty(ZTSConsts.ZTS_PROP_DPOP_ENABLED);
            System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");
        }
    }

    private ResourceContext createDPoPResourceContext(Principal principal, Map<String, Object> attributes,
            String... proofs) {
        return createDPoPResourceContextWithHost("athenz.io:4443", principal, attributes, proofs);
    }

    private ResourceContext createDPoPResourceContextWithHost(final String host, Principal principal,
            Map<String, Object> attributes, String... proofs) {

        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.getRemoteAddr()).thenReturn(MOCKCLIENTADDR);
        Mockito.when(request.isSecure()).thenReturn(true);
        Mockito.when(request.getMethod()).thenReturn("POST");
        Mockito.when(request.getHeaders(DPoPProof.HTTP_HEADER))
                .thenAnswer(invocation -> Collections.enumeration(Arrays.asList(proofs)));
        Mockito.when(request.getHeader("Host")).thenReturn(host);
        Mockito.doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
                .when(request).setAttribute(Mockito.eq(REQUEST_URI_ADDL_QUERY), Mockito.anyString());

        ServerResourceContext rsrcCtx = Mockito.mock(ServerResourceContext.class);
        Mockito.when(rsrcCtx.principal()).thenReturn(principal);
        Mockito.when(rsrcCtx.request()).thenReturn(request);

        RsrcCtxWrapper rsrcCtxWrapper = Mockito.mock(RsrcCtxWrapper.class);
        Mockito.when(rsrcCtxWrapper.context()).thenReturn(rsrcCtx);
        Mockito.when(rsrcCtxWrapper.principal()).thenReturn(principal);
        Mockito.when(rsrcCtxWrapper.request()).thenReturn(request);
        Mockito.when(rsrcCtxWrapper.response()).thenReturn(mockServletResponse);
        Mockito.when(rsrcCtxWrapper.logPrincipal()).thenReturn(principal.getFullName());
        Mockito.when(rsrcCtxWrapper.getPrincipalDomain()).thenReturn(principal.getDomain());
        return rsrcCtxWrapper;
    }

    private JWTClaimsSet verifyAccessToken(ZTSImpl ztsImpl, final String accessToken) {
        ServerPrivateKey serverPrivateKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        try {
            JWSVerifier verifier = JwtsHelper.getJWSVerifier(Crypto.extractPublicKey(serverPrivateKey.getKey()));
            SignedJWT signedJWT = SignedJWT.parse(accessToken);
            assertTrue(signedJWT.verify(verifier));
            return signedJWT.getJWTClaimsSet();
        } catch (Exception ex) {
            fail(ex.getMessage());
            return null;
        }
    }

    private Principal mtlsUserPrincipal() throws IOException {
        Principal principal = SimplePrincipal.create("user_domain", "user",
                "x509-certificate-details", 0, new CertificateAuthority());
        ((SimplePrincipal) principal).setX509Certificate(loadMtlsTokenSpecCertificate());
        return principal;
    }

    private void assertInvalidDPoPProof(ZTSImpl ztsImpl, ResourceContext context, final String request,
            final String reason) {
        try {
            ztsImpl.postAccessTokenRequest(context, request);
            fail("expected invalid dpop proof: " + reason);
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("invalid_dpop_proof: " + reason), ex.getMessage());
        }
    }

    @Test
    public void testPostAccessTokenRequestDPoPDisabledIgnoresHeader() throws IOException {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        assertNull(ztsImpl.dpopProofValidator);
        assertNull(ztsImpl.openIDConfig.getDpop_signing_alg_values_supported());
        assertNull(ztsImpl.oidcPortConfig.getDpop_signing_alg_values_supported());
        assertNull(ztsImpl.oauthConfig.getDpop_signing_alg_values_supported());

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        // with the feature disabled even an invalid proof is ignored and a
        // bearer token is issued (RFC 9449 section 5)

        Map<String, Object> attributes = new HashMap<>();
        ResourceContext context = createDPoPResourceContext(mtlsUserPrincipal(), attributes,
                dpopProof(dpopKeyPair(), ztsImpl.ztsOpenIDIssuer + "/oauth2/token"), "invalid-proof");

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain");
        assertEquals(resp.getToken_type(), "Bearer");

        JWTClaimsSet claimSet = verifyAccessToken(ztsImpl, resp.getAccess_token());
        Map<String, Object> cnf = (Map<String, Object>) claimSet.getClaim("cnf");
        assertEquals(cnf, Map.of("x5t#S256", MTLS_TOKEN_SPEC_CERT_HASH));
        assertFalse(((String) attributes.get(REQUEST_URI_ADDL_QUERY)).contains("dpop_jkt"));

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestDPoPEnabledNoHeader() {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);
        assertNotNull(ztsImpl.dpopProofValidator);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        Map<String, Object> attributes = new HashMap<>();
        ResourceContext context = createDPoPResourceContext(principal, attributes);

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain");
        assertEquals(resp.getToken_type(), "Bearer");
        assertEquals(resp.getScope(), "coretech:role.writers");

        JWTClaimsSet claimSet = verifyAccessToken(ztsImpl, resp.getAccess_token());
        assertEquals(claimSet.getSubject(), "user_domain.user");
        assertEquals(claimSet.getAudience(), List.of("coretech"));
        assertEquals(claimSet.getIssuer(), ztsImpl.ztsOAuthIssuer);
        assertEquals(claimSet.getClaim("scope"), "writers");
        assertNull(claimSet.getClaim("cnf"));
        assertEquals(attributes.get(REQUEST_URI_ADDL_QUERY), "scope=coretech%3Adomain");

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestDPoPWithCertificate() throws IOException {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        KeyPair dpopKey = dpopKeyPair();
        final String jkt = DPoPProof.computeJwkThumbprint(dpopKey.getPublic());
        Map<String, Object> attributes = new HashMap<>();
        ResourceContext context = createDPoPResourceContext(mtlsUserPrincipal(), attributes,
                dpopProof(dpopKey, ztsImpl.ztsOpenIDIssuer + "/oauth2/token"));

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain");
        assertEquals(resp.getToken_type(), "DPoP");

        // the token is bound to both the certificate and the dpop key

        JWTClaimsSet claimSet = verifyAccessToken(ztsImpl, resp.getAccess_token());
        Map<String, Object> cnf = (Map<String, Object>) claimSet.getClaim("cnf");
        assertEquals(cnf, Map.of("x5t#S256", MTLS_TOKEN_SPEC_CERT_HASH, "jkt", jkt));
        assertEquals(attributes.get(REQUEST_URI_ADDL_QUERY), "scope=coretech%3Adomain&dpop_jkt=" + jkt);

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestDPoPWithoutCertificate() {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        KeyPair dpopKey = dpopKeyPair();
        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createDPoPResourceContext(principal, new HashMap<>(),
                dpopProof(dpopKey, ztsImpl.ztsOpenIDIssuer + "/oauth2/token"));

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=coretech:domain");
        assertEquals(resp.getToken_type(), "DPoP");

        JWTClaimsSet claimSet = verifyAccessToken(ztsImpl, resp.getAccess_token());
        Map<String, Object> cnf = (Map<String, Object>) claimSet.getClaim("cnf");
        assertEquals(cnf, Map.of("jkt", DPoPProof.computeJwkThumbprint(dpopKey.getPublic())));

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestDPoPOpenIdScope() {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        KeyPair dpopKey = dpopKeyPair();
        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        ResourceContext context = createDPoPResourceContext(principal, new HashMap<>(),
                dpopProof(dpopKey, ztsImpl.ztsOpenIDIssuer + "/oauth2/token"));

        final String scope = URLEncoder.encode("coretech:domain openid coretech:service.api", StandardCharsets.UTF_8);
        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=client_credentials&scope=" + scope);
        assertEquals(resp.getToken_type(), "DPoP");
        assertNotNull(resp.getId_token());

        // the access token is bound while the id token is not

        JWTClaimsSet claimSet = verifyAccessToken(ztsImpl, resp.getAccess_token());
        assertNotNull(claimSet.getClaim("cnf"));
        JWTClaimsSet idClaimSet = verifyAccessToken(ztsImpl, resp.getId_token());
        assertNull(idClaimSet.getClaim("cnf"));

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestDPoPInvalidProof() {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        Principal principal = SimplePrincipal.create("user_domain", "user",
                "v=U1;d=user_domain;n=user;s=signature", 0, null);
        KeyPair dpopKey = dpopKeyPair();
        final String htu = ztsImpl.ztsOpenIDIssuer + "/oauth2/token";
        final String request = "grant_type=client_credentials&scope=coretech:domain";

        assertInvalidDPoPProof(ztsImpl, createDPoPResourceContext(principal, new HashMap<>(), "invalid-proof"),
                request, "malformed proof");
        assertInvalidDPoPProof(ztsImpl, createDPoPResourceContext(principal, new HashMap<>(), ""),
                request, "empty proof");
        assertInvalidDPoPProof(ztsImpl, createDPoPResourceContext(principal, new HashMap<>(),
                dpopProof(dpopKey, htu), dpopProof(dpopKey, htu)), request, "multiple DPoP headers");
        assertInvalidDPoPProof(ztsImpl, createDPoPResourceContext(principal, new HashMap<>(),
                dpopProof(dpopKey, "https://attacker.athenz.io/zts/v1/oauth2/token")), request, "htu mismatch");

        final String expiredProof = DPoPProof.generate(dpopKey.getPrivate(), dpopKey.getPublic(), "POST", htu,
                null, null, System.currentTimeMillis() / 1000 - 300);
        assertInvalidDPoPProof(ztsImpl, createDPoPResourceContext(principal, new HashMap<>(), expiredProof),
                request, "proof expired");

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestDPoPUnauthenticated() {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);

        // the proof is not validated before the client is authenticated

        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.isSecure()).thenReturn(true);
        Mockito.when(request.getHeaders(DPoPProof.HTTP_HEADER))
                .thenReturn(Collections.enumeration(List.of("invalid-proof")));
        RsrcCtxWrapper context = Mockito.mock(RsrcCtxWrapper.class);
        Mockito.when(context.request()).thenReturn(request);

        try {
            ztsImpl.postAccessTokenRequest(context, "grant_type=client_credentials&scope=coretech:domain");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.UNAUTHORIZED);
        }

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestDPoPMetadata() {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);

        final List<String> algorithms = List.of("ES256", "ES384", "ES512", "RS256", "RS384", "RS512",
                "PS256", "PS384", "PS512");
        assertEquals(ztsImpl.dpopProofValidator.getSupportedAlgorithms(), algorithms);
        assertEquals(ztsImpl.openIDConfig.getDpop_signing_alg_values_supported(), algorithms);
        assertEquals(ztsImpl.oidcPortConfig.getDpop_signing_alg_values_supported(), algorithms);
        assertEquals(ztsImpl.oauthConfig.getDpop_signing_alg_values_supported(), algorithms);

        // grant types are not changed by the dpop support

        assertEquals(ztsImpl.oauthConfig.getGrant_types_supported(), List.of("client_credentials"));

        cloudStore.close();
    }

    @Test
    public void testPostAccessTokenRequestDPoPHostMappedIssuer() throws IOException {

        final String mappingFile = ZTS_DATA_STORE_PATH + "/../dpop_host_issuer_mapping.json";
        Files.write(Paths.get(mappingFile),
                "[{\"host\":\"zts-int.athenz.io\",\"issuer\":\"https://zts-ext.athenz.io/zts/v1\"}]".getBytes());
        System.setProperty(ZTSConsts.ZTS_PROP_HOST_ISSUER_MAPPING_FILE, mappingFile);

        CloudStore cloudStore = new CloudStore();
        try {
            ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);

            // the discovery document for the mapped host includes the dpop algorithms

            HttpServletRequest mappedRequest = Mockito.mock(HttpServletRequest.class);
            Mockito.when(mappedRequest.isSecure()).thenReturn(true);
            Mockito.when(mappedRequest.getLocalPort()).thenReturn(443);
            Mockito.when(mappedRequest.getHeader("Host")).thenReturn("zts-int.athenz.io");
            RsrcCtxWrapper mappedCtx = Mockito.mock(RsrcCtxWrapper.class);
            Mockito.when(mappedCtx.request()).thenReturn(mappedRequest);

            OpenIDConfig openIDConfig = ztsImpl.getOpenIDConfig(mappedCtx);
            assertEquals(openIDConfig.getIssuer(), "https://zts-ext.athenz.io/zts/v1");
            assertEquals(openIDConfig.getDpop_signing_alg_values_supported(),
                    ztsImpl.dpopProofValidator.getSupportedAlgorithms());

            // a request to the mapped host accepts a proof signed for the
            // externally mapped issuer's token endpoint

            SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
            store.processSignedDomain(signedDomain, false);

            Principal principal = SimplePrincipal.create("user_domain", "user",
                    "v=U1;d=user_domain;n=user;s=signature", 0, null);
            final String extHtu = "https://zts-ext.athenz.io/zts/v1/oauth2/token";
            ResourceContext context = createDPoPResourceContextWithHost("zts-int.athenz.io", principal,
                    new HashMap<>(), dpopProof(dpopKeyPair(), extHtu));
            AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                    "grant_type=client_credentials&scope=coretech:domain");
            assertEquals(resp.getToken_type(), "DPoP");

            // the same proof is rejected through a host that is not mapped to that issuer

            assertInvalidDPoPProof(ztsImpl, createDPoPResourceContext(principal, new HashMap<>(),
                    dpopProof(dpopKeyPair(), extHtu)), "grant_type=client_credentials&scope=coretech:domain",
                    "htu does not match request host");
        } finally {
            System.clearProperty(ZTSConsts.ZTS_PROP_HOST_ISSUER_MAPPING_FILE);
            Files.deleteIfExists(Paths.get(mappingFile));
            cloudStore.close();
        }
    }

    @Test
    public void testAccessTokenType() {
        AccessTokenRequest request = new AccessTokenRequest("grant_type=client_credentials&scope=coretech:domain",
                zts.tokenConfigOptions);
        assertEquals(zts.accessTokenType(request), "Bearer");
        request.setDPoPJwkThumbprint("jkt");
        assertEquals(zts.accessTokenType(request), "DPoP");
    }

    @Test
    public void testProcessJAGTokenExchangeRequestDPoP() throws IOException, JOSEException {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);

        File privateKeyFile = new File("src/test/resources/unit_test_zts_private_ec.pem");
        PrivateKey privateKey = Crypto.loadPrivateKey(privateKeyFile);
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String jagToken = createJagToken(privateKey, "0", "user_domain.user", "coretech.jwt",
                "coretech:domain", ztsImpl.ztsOAuthIssuer, expiryTime);

        Principal principal = SimplePrincipal.create("coretech", "jwt",
                "v=U1;d=coretech;n=jwt;s=signature", 0, null);
        ((SimplePrincipal) principal).setX509Certificate(loadMtlsTokenSpecCertificate());

        KeyPair dpopKey = dpopKeyPair();
        final String jkt = DPoPProof.computeJwkThumbprint(dpopKey.getPublic());
        Map<String, Object> attributes = new HashMap<>();
        ResourceContext context = createDPoPResourceContext(principal, attributes,
                dpopProof(dpopKey, ztsImpl.ztsOpenIDIssuer + "/oauth2/token"));

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(context,
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jagToken
                + "&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                + "&client_assertion=" + createClientAssertionToken(privateKey));
        assertEquals(resp.getToken_type(), "DPoP");

        JWTClaimsSet claimSet = verifyAccessToken(ztsImpl, resp.getAccess_token());
        Map<String, Object> cnf = (Map<String, Object>) claimSet.getClaim("cnf");
        assertEquals(cnf, Map.of("x5t#S256", MTLS_TOKEN_SPEC_CERT_HASH, "jkt", jkt));

        // the jag access log data includes the dpop thumbprint

        final String logData = (String) attributes.get(REQUEST_URI_ADDL_QUERY);
        assertTrue(logData.contains("dpop_jkt=" + jkt), logData);
        assertTrue(logData.contains("token_operation=id_jag_exchange"), logData);

        cloudStore.close();
    }

    @Test
    public void testProcessJAGTokenIssueRequestDPoP() {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());

        SignedDomain signedDomain = createSignedDomain("coretech", "weather", "storage", true);
        store.processSignedDomain(signedDomain, false);
        addJAGExchangePolicy("coretech", "user_domain.proxy-user1", "writers");

        PrivateKey privateKey = Crypto.loadPrivateKey(new File("./src/test/resources/unit_test_zts_private_ec.pem"));
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        final String tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                + "&subject_token=" + createIdToken(privateKey, "0", "user_domain.user",
                        "user_domain.proxy-user1", expiryTime)
                + "&audience=https://athenz.io"
                + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                + "&scope=coretech:role.writers";

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        KeyPair dpopKey = dpopKeyPair();
        final String htu = ztsImpl.ztsOpenIDIssuer + "/oauth2/token";

        // a valid proof is accepted but the ID-JAG is not bound

        AccessTokenResponse resp = ztsImpl.postAccessTokenRequest(
                createDPoPResourceContext(principal, new HashMap<>(), dpopProof(dpopKey, htu)), tokenRequest);
        assertEquals(resp.getToken_type(), "N_A");
        assertEquals(resp.getIssued_token_type(), "urn:ietf:params:oauth:token-type:id-jag");
        assertNull(verifyAccessToken(ztsImpl, resp.getAccess_token()).getClaim("cnf"));

        // an invalid proof is rejected

        assertInvalidDPoPProof(ztsImpl, createDPoPResourceContext(principal, new HashMap<>(),
                dpopProof(dpopKey, "https://other.athenz.io/oauth2/token")), tokenRequest, "htu mismatch");

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenImpersonationRequestDPoP() {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);

        store.processSignedDomain(createSignedDomain("sourcedomain", "weather", "storage", true), false);
        store.processSignedDomain(createSignedDomain("targetdomain", "weather", "storage", true), false);
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        PrivateKey privateKey = Crypto.loadPrivateKey(new File("./src/test/resources/unit_test_zts_private_ec.pem"));
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectTokenStr = createSubjectToken(privateKey, "0", "user_domain.user",
                "sourcedomain", List.of("targetdomain:role.writers"), expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(getServerPublicKeyProvider(privateKey));
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain&scope=targetdomain:role.writers",
                tokenConfigOptions);
        accessTokenRequest.setDPoPJwkThumbprint("impersonation-jkt");

        AccessTokenResponse response = ztsImpl.processAccessTokenImpersonationRequest(
                createResourceContext(principal), principal, accessTokenRequest, "user_domain",
                "postAccessTokenRequest");
        assertEquals(response.getToken_type(), "DPoP");

        JWTClaimsSet claimSet = verifyAccessToken(ztsImpl, response.getAccess_token());
        assertEquals(claimSet.getClaim("cnf"), Map.of("jkt", "impersonation-jkt"));

        cloudStore.close();
    }

    @Test
    public void testProcessAccessTokenDelegationRequestDPoP() {

        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = createDPoPZtsImpl(cloudStore);

        store.processSignedDomain(createSignedDomain("sourcedomain", "weather", "storage", true), false);
        store.processSignedDomain(createSignedDomain("targetdomain", "weather", "storage", true), false);
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", "user_domain.proxy-user1");
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", "user_domain.proxy-user1", "writers");

        PrivateKey privateKey = Crypto.loadPrivateKey(new File("./src/test/resources/unit_test_zts_private_ec.pem"));
        long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        String subjectTokenStr = createAccessToken(privateKey, "0", "user_domain.user",
                "sourcedomain", List.of("targetdomain:role.writers"), "user_domain.proxy-user1", null, expiryTime);
        String actorTokenStr = createActorToken(privateKey, "0", "user_domain.proxy-user1",
                "targetdomain", expiryTime);

        Principal principal = SimplePrincipal.create("user_domain", "proxy-user1",
                "v=U1;d=user_domain;n=proxy-user1;s=signature", 0, null);
        TokenConfigOptions tokenConfigOptions = createTokenConfigOptions(ztsImpl);
        tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1"));
        tokenConfigOptions.setPublicKeyProvider(getServerPublicKeyProvider(privateKey));
        AccessTokenRequest accessTokenRequest = new AccessTokenRequest(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&subject_token=" + subjectTokenStr
                + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&actor_token=" + actorTokenStr
                + "&actor_token_type=urn:ietf:params:oauth:token-type:access_token"
                + "&audience=targetdomain&scope=targetdomain:role.writers",
                tokenConfigOptions);
        accessTokenRequest.setDPoPJwkThumbprint("delegation-jkt");

        AccessTokenResponse response = ztsImpl.processAccessTokenDelegationRequest(
                createResourceContext(principal), principal, accessTokenRequest.getActorTokenObj(),
                accessTokenRequest, "user_domain", "postAccessTokenRequest");
        assertEquals(response.getToken_type(), "DPoP");

        JWTClaimsSet claimSet = verifyAccessToken(ztsImpl, response.getAccess_token());
        assertEquals(claimSet.getClaim("cnf"), Map.of("jkt", "delegation-jkt"));
        assertNotNull(claimSet.getClaim("act"));

        cloudStore.close();
    }

    // authenticate a certificate with the given cn through the certificate authority.
    // for role certificates the service identity is included in the principal uri

    private Principal authenticateCertificate(final String cn, final String principalName) throws Exception {

        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = generator.generateKeyPair();

        GeneralName[] sanArray = new GeneralName[]{
                new GeneralName(GeneralName.uniformResourceIdentifier, "athenz://principal/" + principalName)
        };
        final String csr = Crypto.generateX509CSR(keyPair.getPrivate(), keyPair.getPublic(), "CN=" + cn, sanArray);
        PrivateKey caKey = Crypto.loadPrivateKey(new File("src/test/resources/unit_test_zts_private_ec.pem"));
        X509Certificate cert = Crypto.generateX509Certificate(Crypto.getPKCS10CertRequest(csr), caKey,
                new X500Name("CN=athenz-test-ca"), 60, false);

        CertificateAuthority authority = new CertificateAuthority();
        authority.initialize();
        StringBuilder errMsg = new StringBuilder();
        Principal principal = authority.authenticate(new X509Certificate[]{cert}, errMsg);
        assertNotNull(principal, errMsg.toString());
        assertEquals(principal.getFullName(), principalName);
        return principal;
    }

    @DataProvider(name = "roleCertificateExchangeFlows")
    public Object[][] roleCertificateExchangeFlows() {
        return new Object[][] {
                { "jag-issue", "user_domain.proxy-user1" },
                { "jag-exchange", "coretech.jwt" },
                { "impersonation", "user_domain.proxy-user1" },
                { "delegation", "user_domain.proxy-user1" }
        };
    }

    @Test(dataProvider = "roleCertificateExchangeFlows")
    public void testTokenExchangeRoleCertificateRejected(final String flow, final String client) throws Exception {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        PrivateKey tokenKey = Crypto.loadPrivateKey(new File("src/test/resources/unit_test_zts_private_ec.pem"));
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());
        ztsImpl.tokenConfigOptions.setJwtJAGProcessor(createJAGProcessor());
        ztsImpl.tokenConfigOptions.setPublicKeyProvider(getServerPublicKeyProvider(tokenKey));
        ztsImpl.tokenConfigOptions.setOauth2Issuers(Set.of("https://athenz.io:4443/zts/v1", ztsImpl.ztsOAuthIssuer));

        for (String domainName : List.of("coretech", "sourcedomain", "targetdomain")) {
            store.processSignedDomain(createSignedDomain(domainName, "weather", "storage", true), false);
        }

        // the service identity is authorized for all exchange operations

        addJAGExchangePolicy("coretech", client, "writers");
        addTokenSourceExchangePolicy("sourcedomain", "targetdomain", client);
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", client, "writers");

        final long expiryTime = System.currentTimeMillis() / 1000 + 3600;
        final String exchangeRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange";
        final String accessTokenType = "urn:ietf:params:oauth:token-type:access_token";
        String tokenRequest;
        switch (flow) {
            case "jag-issue":
                tokenRequest = exchangeRequest
                        + "&requested_token_type=urn:ietf:params:oauth:token-type:id-jag"
                        + "&subject_token=" + createIdToken(tokenKey, "0", "user_domain.user", client, expiryTime)
                        + "&subject_token_type=urn:ietf:params:oauth:token-type:id_token"
                        + "&audience=https://athenz.io&scope=coretech:role.writers";
                break;
            case "jag-exchange":
                tokenRequest = "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion="
                        + createJagToken(tokenKey, "0", "user_domain.user", client, "coretech:role.writers",
                                ztsImpl.ztsOAuthIssuer, expiryTime);
                break;
            default:
                tokenRequest = exchangeRequest
                        + "&requested_token_type=" + accessTokenType
                        + "&subject_token=" + createAccessToken(tokenKey, "0", "user_domain.user", "sourcedomain",
                                List.of("targetdomain:role.writers"), client, null, expiryTime)
                        + "&subject_token_type=" + accessTokenType
                        + "&audience=targetdomain&scope=targetdomain:role.writers";
                if ("delegation".equals(flow)) {
                    tokenRequest += "&actor_token=" + createActorToken(tokenKey, "0", client, "targetdomain", expiryTime)
                            + "&actor_token_type=" + accessTokenType;
                }
                break;
        }

        // the request is successful with the service identity certificate

        Principal servicePrincipal = authenticateCertificate(client, client);
        assertNull(servicePrincipal.getRoles());
        AccessTokenResponse response = ztsImpl.postAccessTokenRequest(createResourceContext(servicePrincipal), tokenRequest);
        assertNotNull(response.getAccess_token());

        // and must be rejected with a role certificate issued to the same service,
        // whether the certificate is for an unrelated role or the requested role

        for (String roleName : List.of("weather:role.unrelated", "coretech:role.writers", "targetdomain:role.writers")) {
            Principal rolePrincipal = authenticateCertificate(roleName, client);
            assertEquals(rolePrincipal.getRoles(), List.of(roleName));
            try {
                ztsImpl.postAccessTokenRequest(createResourceContext(rolePrincipal), tokenRequest);
                fail("role certificate accepted for " + flow);
            } catch (ResourceException ex) {
                assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
                assertTrue(ex.getMessage().contains("Role Identity not authorized for request"), ex.getMessage());
            }
        }

        cloudStore.close();
    }

    @Test
    public void testDelegationActorTokenIssuedToRoleCertificateRejected() throws Exception {

        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_at_private.pem");
        CloudStore cloudStore = new CloudStore();
        ZTSImpl ztsImpl = new ZTSImpl(cloudStore, store);
        System.setProperty(FilePrivateKeyStore.ATHENZ_PROP_PRIVATE_KEY, "src/test/resources/unit_test_zts_private.pem");

        // actor tokens are issued and signed by the server in this test

        ServerPrivateKey serverKey = getServerPrivateKey(ztsImpl, ztsImpl.keyAlgoForJsonWebObjects);
        ztsImpl.tokenConfigOptions.setJwtIDTProcessor(createIDTokenProcessor());
        ztsImpl.tokenConfigOptions.setPublicKeyProvider(getServerPublicKeyProvider(serverKey.getKey()));
        ztsImpl.tokenConfigOptions.setOauth2Issuers(Set.of(ztsImpl.ztsOAuthIssuer));

        for (String domainName : List.of("coretech", "sourcedomain", "targetdomain")) {
            store.processSignedDomain(createSignedDomain(domainName, "weather", "storage", true), false);
        }
        final String client = "coretech.jwt";
        addTokenTargetExchangePolicy("targetdomain", "sourcedomain", client, "writers");

        PrivateKey tokenKey = Crypto.loadPrivateKey(new File("src/test/resources/unit_test_zts_private_ec.pem"));
        final String accessTokenType = "urn:ietf:params:oauth:token-type:access_token";
        final String delegationRequest = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
                + "&requested_token_type=" + accessTokenType
                + "&subject_token=" + createAccessToken(tokenKey, "0", "user_domain.user", "sourcedomain",
                        List.of("targetdomain:role.writers"), client, null, System.currentTimeMillis() / 1000 + 3600)
                + "&subject_token_type=" + accessTokenType
                + "&audience=targetdomain&scope=targetdomain:role.writers"
                + "&actor_token_type=" + accessTokenType + "&actor_token=";
        final String actorTokenRequest = "grant_type=client_credentials&scope=coretech:role.writers";

        // an actor token issued to the service certificate is accepted with the same certificate

        Principal servicePrincipal = authenticateCertificate(client, client);
        final String serviceToken = ztsImpl.postAccessTokenRequest(createResourceContext(servicePrincipal),
                actorTokenRequest).getAccess_token();
        assertNotNull(ztsImpl.postAccessTokenRequest(createResourceContext(servicePrincipal),
                delegationRequest + serviceToken).getAccess_token());

        // a role certificate can obtain a token for its own role, but that token must not
        // be accepted as an actor token without a certificate, with the role certificate
        // or with some other service certificate

        Principal rolePrincipal = authenticateCertificate("coretech:role.writers", client);
        final String roleToken = ztsImpl.postAccessTokenRequest(createResourceContext(rolePrincipal),
                actorTokenRequest).getAccess_token();
        final String bindingError = "Client certificate does not match actor token cnf.x5t#S256";
        assertDelegationRejected(ztsImpl, null, delegationRequest + roleToken, bindingError);
        assertDelegationRejected(ztsImpl, rolePrincipal, delegationRequest + roleToken,
                "Role Identity not authorized for request");
        assertDelegationRejected(ztsImpl, servicePrincipal, delegationRequest + roleToken, bindingError);

        // id tokens are not bound to a certificate, so they're only issued to the service
        // certificate. otherwise, the role certificate could use one as an actor token

        final String idTokenRequest = "grant_type=client_credentials"
                + "&scope=openid coretech:service.storage coretech:role.writers";
        assertNotNull(ztsImpl.postAccessTokenRequest(createResourceContext(servicePrincipal),
                idTokenRequest).getId_token());
        try {
            final String roleIdToken = ztsImpl.postAccessTokenRequest(createResourceContext(rolePrincipal),
                    idTokenRequest).getId_token();
            ztsImpl.postAccessTokenRequest(createResourceContext(null), delegationRequest + roleIdToken);
            fail("id token issued to role certificate accepted as actor token");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains("Role Identity not authorized for request"), ex.getMessage());
        }

        cloudStore.close();
    }

    private void assertDelegationRejected(ZTSImpl ztsImpl, Principal principal, final String tokenRequest,
            final String expectedError) {
        try {
            ztsImpl.postAccessTokenRequest(createResourceContext(principal), tokenRequest);
            fail("delegation request accepted");
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
            assertTrue(ex.getMessage().contains(expectedError), ex.getMessage());
        }
    }
}
