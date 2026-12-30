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

import java.io.File;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static com.yahoo.athenz.common.ServerCommonConsts.PROP_ATHENZ_CONF;
import static com.yahoo.athenz.common.ServerCommonConsts.ZTS_PROP_FILE_NAME;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertThrows;

import com.yahoo.athenz.auth.ServerPrivateKey;
import com.yahoo.athenz.common.metrics.Metric;
import com.yahoo.athenz.common.server.dns.HostnameResolver;
import com.yahoo.athenz.common.server.store.ChangeLogStore;
import com.yahoo.athenz.zts.store.MockZMSFileChangeLogStore;
import org.mockito.Mockito;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.common.utils.SignUtils;
import com.yahoo.athenz.instance.provider.InstanceProvider;
import com.yahoo.athenz.zms.DomainData;
import com.yahoo.athenz.zms.Role;
import com.yahoo.athenz.zms.RoleMember;
import com.yahoo.athenz.zms.ServiceIdentity;
import com.yahoo.athenz.zms.SignedDomain;
import com.yahoo.athenz.zts.InstanceProviderManager.ProviderScheme;
import com.yahoo.athenz.zts.store.DataStore;
import com.yahoo.rdl.Timestamp;

import javax.net.ssl.SSLContext;

public class InstanceProviderManagerTest {

    private PrivateKey privateKey = null;
    private Metric ztsMetric = null;
    private DataStore store = null;
    
    private static final String ZTS_DATA_STORE_PATH = "/tmp/zts_server_unit_tests/zts_root";
    private static final String ZTS_PRIVATE_KEY = "src/test/resources/unit_test_zts_private.pem";
    
    @BeforeClass
    public void setUpClass() {
        System.setProperty(PROP_ATHENZ_CONF, "src/test/resources/athenz.conf");
        System.setProperty(ZTS_PROP_FILE_NAME, "src/test/resources/zts.properties");

        // setup our metric class

        ztsMetric = new com.yahoo.athenz.common.metrics.impl.NoOpMetric();
    }
    
    @BeforeMethod
    public void setup() {

        // we want to make sure we start we clean dir structure

        ZTSTestUtils.deleteDirectory(new File(ZTS_DATA_STORE_PATH));

        File privKeyFile = new File(ZTS_PRIVATE_KEY);
        String privKey = Crypto.encodedFile(privKeyFile);
        
        privateKey = Crypto.loadPrivateKey(Crypto.ybase64DecodeString(privKey));
        
        ChangeLogStore structStore = new MockZMSFileChangeLogStore("/tmp/zts_server_unit_tests/zts_root",
                privateKey, "0");
        
        System.setProperty(ZTSConsts.ZTS_PROP_PROVIDER_ENDPOINTS, ".athenz2.com,.athenz.com");
        
        store = new DataStore(structStore, null, ztsMetric);
    }

    @AfterMethod
    public void shutdown() {
        ZTSTestUtils.deleteDirectory(new File(ZTS_DATA_STORE_PATH));
        System.clearProperty(ZTSConsts.ZTS_PROP_PROVIDER_ENDPOINTS);
    }
    
    private SignedDomain createSignedDomainClassEndpoint(String domainName, String serviceName,
            boolean includeService, boolean includeEndPoint) {
        return createSignedDomain(domainName, serviceName, includeService,
                includeEndPoint, "class://com.yahoo.athenz.zts.InstanceTestProvider");
    }
    
    private SignedDomain createSignedDomainHttpsEndpoint(String domainName, String serviceName,
            boolean includeService, boolean includeEndPoint) {
        return createSignedDomain(domainName, serviceName, includeService,
                includeEndPoint, "https://provider.athenz.com:4443");
    }
    
    private SignedDomain createSignedDomain(String domainName, String serviceName,
            boolean includeService, boolean includeEndPoint, String endPoint) {
        
        SignedDomain signedDomain = new SignedDomain();
        
        List<Role> roles = new ArrayList<>();

        Role role = new Role();
        role.setName(domainName + ":role.admin");
        List<RoleMember> members = new ArrayList<>();
        members.add(new RoleMember().setMemberName("user_domain.adminuser"));
        role.setRoleMembers(members);
        roles.add(role);
        
        List<ServiceIdentity> services = new ArrayList<>();
        ServiceIdentity service = new ServiceIdentity();
        service.setName(domainName + "." + serviceName);
            
        if (includeEndPoint) {
            service.setProviderEndpoint(endPoint);
        }
        services.add(service);
        
        List<com.yahoo.athenz.zms.Policy> policies = new ArrayList<>();

        com.yahoo.athenz.zms.Policy policy = new com.yahoo.athenz.zms.Policy();
        com.yahoo.athenz.zms.Assertion assertion = new com.yahoo.athenz.zms.Assertion();
        assertion.setResource(domainName + ":instance");
        assertion.setAction("read");
        assertion.setRole(domainName + ":role.admin");
        
        List<com.yahoo.athenz.zms.Assertion> assertions = new ArrayList<>();
        assertions.add(assertion);
        
        policy.setAssertions(assertions);
        policy.setName(domainName + ":policy.test");
        policies.add(policy);
        
        com.yahoo.athenz.zms.DomainPolicies domainPolicies = new com.yahoo.athenz.zms.DomainPolicies();
        domainPolicies.setDomain(domainName);
        domainPolicies.setPolicies(policies);
        
        com.yahoo.athenz.zms.SignedPolicies signedPolicies = new com.yahoo.athenz.zms.SignedPolicies();
        signedPolicies.setContents(domainPolicies);
        signedPolicies.setSignature(Crypto.sign(SignUtils.asCanonicalString(domainPolicies), privateKey));
        signedPolicies.setKeyId("0");
        
        DomainData domain = new DomainData();
        domain.setName(domainName);
        domain.setRoles(roles);
        if (includeService) {
            domain.setServices(services);
        }
        domain.setPolicies(signedPolicies);
        domain.setModified(Timestamp.fromCurrentTime());
        
        signedDomain.setDomain(domain);

        signedDomain.setSignature(Crypto.sign(SignUtils.asCanonicalString(domain), privateKey));
        signedDomain.setKeyId("0");
        
        return signedDomain;
    }
    
    @Test
    public void testGetHttpsProviderInvalidName() {

        SignedDomain signedDomain = createSignedDomainHttpsEndpoint("coretech", "weather", true, true);
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech", null, null);
        assertNull(client);
    }
    
    @Test
    public void testGetHttpsProvider() throws NoSuchAlgorithmException {

        SignedDomain signedDomain = createSignedDomainHttpsEndpoint("coretech", "weather", true, true);
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, SSLContext.getDefault(),
                null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech.weather", null, null);
        assertNotNull(client);
        client.close();
    }
    
    @Test
    public void testGetHttpsProviderUnknownProvider() throws NoSuchAlgorithmException {

        SignedDomain signedDomain = createSignedDomainHttpsEndpoint("coretech", "weather", true, true);
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, SSLContext.getDefault(),
                null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech.weather2", null, null);
        assertNull(client);
    }
    
    @Test
    public void testGetClassProvider() {

        SignedDomain signedDomain = createSignedDomainClassEndpoint("coretech", "weather", true, true);
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech.weather", new HostnameResolver(){}, null);
        assertNotNull(client);
        client.close();
    }

    @Test
    public void testGetClassProviderForZTS() {

        SignedDomain signedDomain = createSignedDomainClassEndpoint("sys.auth", "zts", true, true);
        store.processSignedDomain(signedDomain, false);

        PrivateKey ecPrivateKey = Crypto.loadPrivateKey(new File("src/test/resources/unit_test_zts_private_ec.pem"));
        ServerPrivateKey serverPrivateKey = new ServerPrivateKey(ecPrivateKey, "0");
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null,
                serverPrivateKey, null, null, null);
        InstanceProvider client = provider.getProvider("sys.auth.zts", new HostnameResolver(){}, null);
        assertNotNull(client);
        client.close();
    }

    @Test
    public void testSetServerPrivateKey() {

        PrivateKey ecPrivateKey = Crypto.loadPrivateKey(new File("src/test/resources/unit_test_zts_private_ec.pem"));
        InstanceProviderManager manager = new InstanceProviderManager(null, null, null,
                new ServerPrivateKey(ecPrivateKey, "ec-0"), null, null, null);

        final String className = "com.yahoo.athenz.zts.KeyRecordingInstanceProvider";
        KeyRecordingInstanceProvider ztsProvider = (KeyRecordingInstanceProvider) manager.getClassProvider(
                className, "sys.auth.zts", null, new HostnameResolver(){}, null);
        KeyRecordingInstanceProvider otherProvider = (KeyRecordingInstanceProvider) manager.getClassProvider(
                className, "sys.auth.other", null, new HostnameResolver(){}, null);
        assertEquals(ztsProvider.keyIds, List.of("ec-0"));
        assertTrue(otherProvider.keyIds.isEmpty());

        // only the cached zts provider gets the new key

        manager.setServerPrivateKey(new ServerPrivateKey(ecPrivateKey, "ec-1"));
        assertEquals(ztsProvider.keyIds, List.of("ec-0", "ec-1"));
        assertTrue(otherProvider.keyIds.isEmpty());
        assertSame(manager.getClassProvider(className, "sys.auth.zts", null, new HostnameResolver(){}, null),
                ztsProvider);
    }

    @Test
    public void testSetServerPrivateKeyRollback() {

        PrivateKey ecPrivateKey = Crypto.loadPrivateKey(new File("src/test/resources/unit_test_zts_private_ec.pem"));
        InstanceProviderManager manager = new InstanceProviderManager(null, null, null,
                new ServerPrivateKey(ecPrivateKey, "ec-0"), null, null, null);

        // two cached sys.auth.zts providers, e.g. after the provider endpoint class changed

        KeyRecordingInstanceProvider accepting = (KeyRecordingInstanceProvider) manager.getClassProvider(
                "com.yahoo.athenz.zts.KeyRecordingInstanceProvider", "sys.auth.zts", null,
                new HostnameResolver(){}, null);
        KeyRecordingInstanceProvider rejecting = (KeyRecordingInstanceProvider) manager.getClassProvider(
                "com.yahoo.athenz.zts.KeyRecordingInstanceProvider$Second", "sys.auth.zts", null,
                new HostnameResolver(){}, null);

        ServerPrivateKey rejectedKey = new ServerPrivateKey(ecPrivateKey,
                KeyRecordingInstanceProvider.SECOND_REJECTED_KEY_ID);
        assertThrows(IllegalArgumentException.class, () -> manager.setServerPrivateKey(rejectedKey));

        // whichever order the providers were updated in, both end up on the previous key

        assertEquals(accepting.keyIds.get(accepting.keyIds.size() - 1), "ec-0");
        assertEquals(rejecting.keyIds, List.of("ec-0"));

        manager.setServerPrivateKey(new ServerPrivateKey(ecPrivateKey, "ec-1"));
        assertEquals(accepting.keyIds.get(accepting.keyIds.size() - 1), "ec-1");
        assertEquals(rejecting.keyIds, List.of("ec-0", "ec-1"));
    }

    @Test
    public void testSetServerPrivateKeyProviderNameSuffix() {

        PrivateKey ecPrivateKey = Crypto.loadPrivateKey(new File("src/test/resources/unit_test_zts_private_ec.pem"));
        InstanceProviderManager manager = new InstanceProviderManager(null, null, null,
                new ServerPrivateKey(ecPrivateKey, "ec-0"), null, null, null);

        // a provider whose name merely ends with sys.auth.zts must never get the zts key

        KeyRecordingInstanceProvider suffixProvider = (KeyRecordingInstanceProvider) manager.getClassProvider(
                "com.yahoo.athenz.zts.KeyRecordingInstanceProvider", "acme-sys.auth.zts", null,
                new HostnameResolver(){}, null);
        manager.setServerPrivateKey(new ServerPrivateKey(ecPrivateKey, "ec-1"));
        assertTrue(suffixProvider.keyIds.isEmpty());
    }

    @Test
    public void testSetServerPrivateKeyRejected() {

        PrivateKey ecPrivateKey = Crypto.loadPrivateKey(new File("src/test/resources/unit_test_zts_private_ec.pem"));
        InstanceProviderManager manager = new InstanceProviderManager(null, null, null,
                new ServerPrivateKey(ecPrivateKey, "ec-0"), null, null, null);

        final String className = "com.yahoo.athenz.zts.KeyRecordingInstanceProvider";
        KeyRecordingInstanceProvider ztsProvider = (KeyRecordingInstanceProvider) manager.getClassProvider(
                className, "sys.auth.zts", null, new HostnameResolver(){}, null);

        ServerPrivateKey rejectedKey = new ServerPrivateKey(ecPrivateKey, KeyRecordingInstanceProvider.REJECTED_KEY_ID);
        assertThrows(IllegalArgumentException.class, () -> manager.setServerPrivateKey(rejectedKey));
        assertEquals(ztsProvider.keyIds, List.of("ec-0"));

        manager.setServerPrivateKey(new ServerPrivateKey(ecPrivateKey, "ec-1"));
        assertEquals(ztsProvider.keyIds, List.of("ec-0", "ec-1"));
    }

    @Test
    public void testSetServerPrivateKeyDuringProviderCreation() {

        PrivateKey ecPrivateKey = Crypto.loadPrivateKey(new File("src/test/resources/unit_test_zts_private_ec.pem"));
        InstanceProviderManager manager = new InstanceProviderManager(null, null, null,
                new ServerPrivateKey(ecPrivateKey, "ec-0"), null, null, null);

        KeyRecordingInstanceProvider.initializeHook =
                () -> manager.setServerPrivateKey(new ServerPrivateKey(ecPrivateKey, "ec-1"));
        try {
            KeyRecordingInstanceProvider ztsProvider = (KeyRecordingInstanceProvider) manager.getClassProvider(
                    "com.yahoo.athenz.zts.KeyRecordingInstanceProvider", "sys.auth.zts", null,
                    new HostnameResolver(){}, null);
            assertEquals(ztsProvider.keyIds, List.of("ec-0", "ec-1"));
        } finally {
            KeyRecordingInstanceProvider.initializeHook = null;
        }
    }

    @Test
    public void testGetClassProviderException() {

        SignedDomain signedDomain = createSignedDomainClassEndpoint("coretech", "weather", true, true);
        store.processSignedDomain(signedDomain, false);

        System.setProperty("athenz.instance.test.provider.init.exception", "true");
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech.weather", new HostnameResolver(){}, null);
        assertNull(client);
        System.clearProperty("athenz.instance.test.provider.init.exception");
    }

    @Test
    public void testGetProviderClientInvalidDomain() {

        SignedDomain signedDomain = createSignedDomainHttpsEndpoint("coretech", "weather", true, true);
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech2.weather", null, null);
        assertNull(client);
    }
    
    @Test
    public void testGetProviderClientInvalidService() {

        SignedDomain signedDomain = createSignedDomainHttpsEndpoint("coretech", "weather", true, true);
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech.weather2", null, null);
        assertNull(client);
    }
    
    @Test
    public void testGetProviderClientNoEndpoint() {

        SignedDomain signedDomain = createSignedDomainHttpsEndpoint("coretech", "weather", true, false);
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech.weather", null, null);
        assertNull(client);
    }
    
    @Test
    public void testGetProviderClientInvalidEndpoint() {

        SignedDomain signedDomain = createSignedDomain("coretech", "weather",
                true, true, "http://invalid");
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech.weather", null, null);
        assertNull(client);
    }
    
    @Test
    public void testGetProviderClientInvalidEndpointParse() {

        SignedDomain signedDomain = createSignedDomain("coretech", "weather",
                true, true, "://test.athenz.com/");
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech.weather", null, null);
        assertNull(client);
    }
    
    @Test
    public void testGetProviderClientNoServices() {

        SignedDomain signedDomain = createSignedDomainHttpsEndpoint("coretech", "weather", false, true);
        store.processSignedDomain(signedDomain, false);
        
        InstanceProviderManager provider = new InstanceProviderManager(store, null, null, null, null, null, null);
        InstanceProvider client = provider.getProvider("coretech.weather", null, null);
        assertNull(client);
    }
    
    @Test
    public void testGetProviderScheme() throws URISyntaxException {

        InstanceProviderManager provider = new InstanceProviderManager(null, null, null, null, null, null, null);

        URI uri = new URI("https://test.athenz2.com/");
        assertEquals(provider.getProviderScheme(uri), ProviderScheme.HTTPS);
        
        uri = new URI("class://com.yahoo.athenz.AWSProvider");
        assertEquals(provider.getProviderScheme(uri), ProviderScheme.CLASS);
        
        uri = new URI("http://test.athenz2.com/");
        assertEquals(provider.getProviderScheme(uri), ProviderScheme.UNKNOWN);
        
        uri = new URI("ftp://test.athenz2.com/");
        assertEquals(provider.getProviderScheme(uri), ProviderScheme.UNKNOWN);
        
        uri = new URI("test.athenz2.com/");
        assertEquals(provider.getProviderScheme(uri), ProviderScheme.UNKNOWN);
    }
    
    @Test
    public void testGetProviderEndpointScheme() throws URISyntaxException {
        
        InstanceProviderManager provider = new InstanceProviderManager(null, null, null, null, null, null, null);
        URI uri = new URI("https://test.athenz2.com/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.HTTPS);
        
        uri = new URI("https://test.athenz2.com:4443/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.HTTPS);
        
        uri = new URI("https://test.athenz2.com:4443/test1");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.HTTPS);
        
        uri = new URI("class://com.yahoo.athenz.AWSProvider");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.CLASS);

        uri = new URI("http://test.athenz.com/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);
        
        uri = new URI("https://test.athenz4.com/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);
        
        uri = new URI("http://test.athenz.com:4443/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);
        
        uri = new URI("http://test.athenz.com:4443/test1");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);
        
        uri = new URI("http://:4443?key=value");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);

        uri = new URI("http://test.athenz3.com/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);

        uri = new URI("http://test.athenz3.com:4443/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);

        uri = new URI("http://test.athenz3.com:4443/test1");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);
        
        uri = new URI("test.athenz.com/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);

        uri = new URI("file://test.athenz.com/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);

        uri = new URI("//test.athenz.com/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);

        uri = new URI("test://test.athenz.com:4443/");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);

        uri = new URI("uri://test.athenz.com:4443/test1");
        assertEquals(provider.getProviderEndpointScheme(uri), ProviderScheme.UNKNOWN);
    }
    
    @Test
    public void testGetClassInstance() {
        HostnameResolver hostnameResolver = new HostnameResolver(){};

        InstanceProviderManager providerManager = new InstanceProviderManager(null, null, null, null, null, null, null);
        InstanceProvider provider = providerManager.getClassProvider("unknown.class", "provider", null,  hostnameResolver, null);
        assertNull(provider);
        
        provider = providerManager.getClassProvider("com.yahoo.athenz.instance.provider.impl.InstanceAWSProvider",
                "provider", null, hostnameResolver, null);
        assertNotNull(provider);

        provider = providerManager.getClassProvider("com.yahoo.athenz.instance.provider.impl.InstanceAWSECSProvider",
                "provider", null, hostnameResolver, null);
        assertNotNull(provider);

        provider = providerManager.getClassProvider("com.yahoo.athenz.instance.provider.impl.InstanceAWSLambdaProvider",
                "provider", null, hostnameResolver, null);
        assertNotNull(provider);

        // we should get this from the cache now
        
        provider = providerManager.getClassProvider("com.yahoo.athenz.instance.provider.impl.InstanceAWSProvider",
                "provider", null, hostnameResolver, null);
        assertNotNull(provider);
        
        // some invalid class name
        
        provider = providerManager.getClassProvider("com.yahoo.athenz.unknown.class", "provider",
                null, hostnameResolver, null);
        assertNull(provider);
        
        // class name that doesn't implement expected interface

        providerManager.getClassProvider("com.yahoo.athenz.zts.ZTSConsts", "provider", null, hostnameResolver, null);
        assertNull(provider);
    }
    
    @Test
    public void testVerifyProviderEndpoint() {
        InstanceProviderManager providerManager = new InstanceProviderManager(null, null, null, null, null, null, null);
        assertTrue(providerManager.verifyProviderEndpoint("test1.athenz.com"));
        assertTrue(providerManager.verifyProviderEndpoint("test1.athenz2.com"));
        assertFalse(providerManager.verifyProviderEndpoint("test1.athenz3.com"));
        
        // now let's remove our config in which case all is true
        
        providerManager.providerEndpoints = Collections.emptyList();
        assertTrue(providerManager.verifyProviderEndpoint("test1.athenz.com"));
        assertTrue(providerManager.verifyProviderEndpoint("test1.athenz2.com"));
        assertTrue(providerManager.verifyProviderEndpoint("test1.athenz3.com"));
    }

    @Test
    public void testGetProviderEndpoint() throws URISyntaxException {
        InstanceProviderManager providerManager = new InstanceProviderManager(null, null, null, null, null, null, null);

        String providerEndpoint = "https://test.athenz2.com/";
        URI uri = new URI(providerEndpoint);
        assertEquals(providerManager.getProviderEndpoint(uri, false, providerEndpoint), providerEndpoint);

        providerEndpoint = "https://athenz.client@test.athenz2.com/";
        uri = new URI(providerEndpoint);
        assertEquals(providerManager.getProviderEndpoint(uri, true, providerEndpoint), "https://test.athenz2.com/");

        providerEndpoint = "https://athenz.client%82@test.athenz2.com/";
        uri = new URI(providerEndpoint);
        assertEquals(providerManager.getProviderEndpoint(uri, true, providerEndpoint), "https://test.athenz2.com/");
    }

    @Test
    public void testGetSSLContext() {

        SSLContext serverContext = Mockito.mock(SSLContext.class);
        SSLContext clientContext = Mockito.mock(SSLContext.class);

        // when both are specified, the appropriate context is returned

        InstanceProviderManager providerManager = new InstanceProviderManager(null, serverContext, clientContext,
                null, null, null, null);
        assertEquals(providerManager.getSSLContext(true), clientContext);
        assertEquals(providerManager.getSSLContext(false), serverContext);

        // if client is only specified then we get that for both values

        providerManager = new InstanceProviderManager(null, null, clientContext, null, null, null, null);
        assertEquals(providerManager.getSSLContext(true), clientContext);
        assertEquals(providerManager.getSSLContext(false), clientContext);

        // if server is only specified then we get that for both values

        providerManager = new InstanceProviderManager(null, serverContext, null, null, null, null, null);
        assertEquals(providerManager.getSSLContext(true), serverContext);
        assertEquals(providerManager.getSSLContext(false), serverContext);
    }
}
