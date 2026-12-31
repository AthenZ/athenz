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
package com.yahoo.athenz.zts.cert;

import com.yahoo.athenz.common.server.dns.HostnameResolver;
import com.yahoo.athenz.common.server.ssh.SSHCertRecord;
import com.yahoo.athenz.common.server.ssh.SSHSigner;
import com.yahoo.athenz.common.server.util.config.dynamic.DynamicConfigBoolean;
import com.yahoo.athenz.zts.CertType;
import com.yahoo.athenz.zts.InstanceIdentity;
import com.yahoo.athenz.zts.SSHCertRequest;
import com.yahoo.athenz.zts.SSHCertRequestData;
import com.yahoo.athenz.zts.SSHCertRequestMeta;
import com.yahoo.athenz.zts.SSHCertificate;
import com.yahoo.athenz.zts.SSHCertificates;
import com.yahoo.athenz.zts.ZTSConsts;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;

public class SSHCsrConverterTest {

    private static final String SIA_HOST_CSR = "{\"principals\":[\"api.sports.athenz.cloud\"],\"pubkey\":\"key\","
            + "\"reqip\":\"10.1.2.3\",\"requser\":\"sports.api\",\"certtype\":\"host\",\"transid\":\"1234\","
            + "\"ips\":[\"10.1.2.3\"],\"command\":\"ls\",\"other\":1}";

    // settings of the manager, restored since other test classes may depend on them

    private static final Map<String, String> SETTINGS = Map.of(
            ZTSConsts.ZTS_PROP_CERT_FILE_STORE_PATH, "/tmp/zts_server_cert_store",
            ZTSConsts.ZTS_PROP_CERT_SIGNER_FACTORY_CLASS, "");

    private final Map<String, String> savedSettings = new HashMap<>();

    @BeforeMethod
    public void setup() {
        SETTINGS.forEach((name, value) -> savedSettings.put(name, System.setProperty(name, value)));
    }

    @AfterMethod
    public void cleanup() {
        savedSettings.forEach((name, value) -> {
            if (value == null) {
                System.clearProperty(name);
            } else {
                System.setProperty(name, value);
            }
        });
    }

    @Test
    public void testConvertHost() {
        SSHCertRequest request = SSHCsrConverter.convert(SIA_HOST_CSR, "host");
        assertNull(request.getCsr());
        assertEquals(request.getCertRequestData().getPrincipals(), List.of("api.sports.athenz.cloud"));
        assertEquals(request.getCertRequestData().getPublicKey(), "key");
        assertNull(request.getCertRequestData().getSources());
        assertNull(request.getCertRequestData().getCommand());
        assertEquals(request.getCertRequestMeta().getKeyIdPrincipals(), List.of("api.sports.athenz.cloud"));
        assertEquals(request.getCertRequestMeta().getCertType(), "host");
        assertEquals(request.getCertRequestMeta().getOrigin(), "10.1.2.3");
        assertEquals(request.getCertRequestMeta().getRequestor(), "sports.api");
        assertEquals(request.getCertRequestMeta().getTransId(), "1234");

        request = SSHCsrConverter.convert(
                "{\"principals\":[\"a\",\"b\"],\"xprincipals\":[\"b\"],\"certtype\":\"host\"}", "host");
        assertEquals(request.getCertRequestData().getPrincipals(), List.of("b"));
        assertEquals(request.getCertRequestMeta().getKeyIdPrincipals(), List.of("a", "b"));

        request = SSHCsrConverter.convert(
                "{\"principals\":[\"a\"],\"xprincipals\":[],\"certtype\":\"host\"}", "host");
        assertEquals(request.getCertRequestData().getPrincipals(), List.of("a"));
    }

    @Test
    public void testConvertUserKeepsRestrictions() {
        SSHCertRequest request = SSHCsrConverter.convert("{\"principals\":[\"joe\"],\"xprincipals\":[\"root\"],"
                + "\"certtype\":\"user\",\"ips\":[\"10.1.2.3\"],\"command\":\"ls\"}", "user");
        assertEquals(request.getCertRequestData().getPrincipals(), List.of("joe"));
        assertEquals(request.getCertRequestData().getSources(), List.of("10.1.2.3"));
        assertEquals(request.getCertRequestData().getCommand(), "ls");
        assertNull(request.getCertRequestMeta().getKeyIdPrincipals());
    }

    @Test
    public void testConvertInvalid() {
        assertNull(SSHCsrConverter.convert("not-json", "host"));
        assertNull(SSHCsrConverter.convert("null", "host"));
        assertNull(SSHCsrConverter.convert("{}", "host"));
        assertNull(SSHCsrConverter.convert(SIA_HOST_CSR, "user"));
    }

    private static SSHCertRequest signedRequest(boolean dataRequired, boolean validNames, String csr,
            String certType) throws Exception {
        SSHSigner signer = Mockito.mock(SSHSigner.class);
        Mockito.when(signer.isCertRequestDataRequired()).thenReturn(dataRequired);
        Mockito.when(signer.generateCertificate(Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(),
                Mockito.any())).thenReturn(new SSHCertificates()
                        .setCertificates(Collections.singletonList(new SSHCertificate().setCertificate("cert"))));
        HostnameResolver resolver = Mockito.mock(HostnameResolver.class);
        Mockito.when(resolver.isValidHostCnameList("sports.api", "host1", List.of("api.sports.athenz.cloud"),
                CertType.SSH_HOST)).thenReturn(validNames);

        InstanceCertManager manager = new InstanceCertManager(null, null, resolver, new DynamicConfigBoolean(true));
        try {
            assertFalse(manager.isSSHCertRequestDataRequired());
            manager.setSSHSigner(signer);
            assertEquals(manager.isSSHCertRequestDataRequired(), dataRequired);
            SSHCertRecord record = new SSHCertRecord();
            record.setService("sports.api");
            record.setClientIP("10.1.2.3");
            boolean result = manager.generateSSHIdentity(null, new InstanceIdentity().setName("sports.api"),
                    "host1", csr, null, record, certType, true, Collections.emptySet(), null);
            ArgumentCaptor<SSHCertRequest> captor = ArgumentCaptor.forClass(SSHCertRequest.class);
            Mockito.verify(signer, Mockito.times(result ? 1 : 0)).generateCertificate(Mockito.any(),
                    captor.capture(), Mockito.any(), Mockito.any(), Mockito.any());
            return result ? captor.getValue() : null;
        } finally {
            manager.shutdown();
        }
    }

    @Test
    public void testServerOnlyConvertsForSignersThatRequireIt() throws Exception {

        // by default the csr is passed through exactly as before, even if its
        // principals would not be valid

        assertFalse(new SSHSigner() { }.isCertRequestDataRequired());
        assertEquals(signedRequest(false, false, SIA_HOST_CSR, "host"), new SSHCertRequest().setCsr(SIA_HOST_CSR));

        assertEquals(signedRequest(true, true, SIA_HOST_CSR, "host"), SSHCsrConverter.convert(SIA_HOST_CSR, "host"));
        assertNull(signedRequest(true, false, SIA_HOST_CSR, "host"));
        assertNull(signedRequest(true, true, SIA_HOST_CSR, "user"));

        String userCsr = "{\"principals\":[\"joe\"],\"certtype\":\"user\",\"reqip\":\"10.1.2.3\"}";
        assertTrue(SSHCsrConverter.convert(userCsr, "user").equals(signedRequest(true, true, userCsr, "user")));
    }

    private static String recordPrincipals(boolean dataRequired, String csr, SSHCertRequest request) throws Exception {
        HostnameResolver resolver = Mockito.mock(HostnameResolver.class);
        Mockito.when(resolver.isValidHostname("host1")).thenReturn(true);
        return recordPrincipals(dataRequired, csr, request, resolver);
    }

    private static String recordPrincipals(boolean dataRequired, String csr, SSHCertRequest request,
            HostnameResolver resolver) throws Exception {
        SSHSigner signer = Mockito.mock(SSHSigner.class);
        Mockito.when(signer.isCertRequestDataRequired()).thenReturn(dataRequired);
        Mockito.when(signer.generateCertificate(Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(),
                Mockito.any())).thenReturn(new SSHCertificates()
                        .setCertificates(Collections.singletonList(new SSHCertificate().setCertificate("cert"))));

        InstanceCertManager manager = new InstanceCertManager(null, null, resolver, new DynamicConfigBoolean(true));
        try {
            manager.setSSHSigner(signer);
            SSHCertRecord record = new SSHCertRecord();
            record.setService("sports.api");
            boolean result = manager.generateSSHIdentity(null, new InstanceIdentity().setName("sports.api"),
                    "host1", csr, request, record, "host", true, Set.of("10.1.2.3", "vm1"), null);
            Mockito.verify(signer, Mockito.times(result ? 1 : 0)).generateCertificate(Mockito.any(), Mockito.any(),
                    Mockito.any(), Mockito.any(), Mockito.any());
            return result ? record.getPrincipals() : null;
        } finally {
            manager.shutdown();
        }
    }

    @Test
    public void testRecordPrincipals() throws Exception {
        String csr = "{\"principals\":[\"key-id-name\"],\"xprincipals\":[\"host1\"],\"certtype\":\"host\"}";
        SSHCertRequest request = new SSHCertRequest()
                .setCertRequestData(new SSHCertRequestData().setPrincipals(List.of("host1")))
                .setCertRequestMeta(new SSHCertRequestMeta().setKeyIdPrincipals(List.of("key-id-name")));

        assertEquals(recordPrincipals(true, csr, null), "host1");
        assertEquals(recordPrincipals(true, null, request), "host1");
        assertEquals(recordPrincipals(true, null, new SSHCertRequest()), "127.0.0.1");

        // unchanged for all other signers

        assertEquals(Set.of(recordPrincipals(false, csr, null).split(",")), Set.of("host1", "key-id-name"));
        assertEquals(Set.of(recordPrincipals(false, null, request).split(",")), Set.of("host1", "key-id-name"));
    }

    @Test
    public void testOriginIsClientIP() throws Exception {
        for (boolean dataRequired : new boolean[] {true, false}) {
            SSHSigner signer = Mockito.mock(SSHSigner.class);
            Mockito.when(signer.isCertRequestDataRequired()).thenReturn(dataRequired);
            InstanceCertManager manager = new InstanceCertManager(null, null, null, new DynamicConfigBoolean(true));
            try {
                manager.setSSHSigner(signer);
                SSHCertRecord record = new SSHCertRecord();
                record.setService("sports.api");
                record.setClientIP("10.1.2.3");
                InstanceIdentity identity = new InstanceIdentity().setName("sports.api");
                String csr = "{\"principals\":[\"vm1\"],\"certtype\":\"host\",\"reqip\":\"10.9.9.9\"}";

                if (dataRequired) {
                    manager.generateSSHIdentity(null, identity, "host1", csr, null, record, "host", true,
                            Set.of("vm1"), null);
                    manager.generateSSHIdentity(null, identity, "host1", null, originRequest("host"), record, "host",
                            true, Set.of("vm1"), null);
                }
                manager.generateSSHIdentity(null, identity, null, csr.replace("host", "user"), null, null, "user",
                        true, Collections.emptySet(), null, "10.1.2.3");
                manager.generateSSHIdentity(null, identity, null, null, originRequest("user"), null, "user", true,
                        Collections.emptySet(), null, "10.1.2.3");
                manager.generateSSHCertificates(null, originRequest("user"), null, "10.1.2.3");

                // the origin is not known without a client ip address or record

                manager.generateSSHIdentity(null, identity, null, null, originRequest("user"), null, "user", true,
                        Collections.emptySet(), null);

                ArgumentCaptor<SSHCertRequest> captor = ArgumentCaptor.forClass(SSHCertRequest.class);
                Mockito.verify(signer, Mockito.times(dataRequired ? 6 : 4)).generateCertificate(Mockito.any(),
                        captor.capture(), Mockito.any(), Mockito.any(), Mockito.any());
                List<String> origins = new ArrayList<>();
                captor.getAllValues().stream().filter(request -> request.getCertRequestMeta() != null)
                        .forEach(request -> origins.add(request.getCertRequestMeta().getOrigin()));
                assertEquals(origins, dataRequired
                        ? Arrays.asList("10.1.2.3", "10.1.2.3", "10.1.2.3", "10.1.2.3", "10.1.2.3", null)
                        : List.of("10.9.9.9", "10.9.9.9", "10.9.9.9"));

                // a request without the meta object is left for the signer to reject

                SSHCertRequest noMeta = new SSHCertRequest();
                manager.setSSHRequestOrigin(noMeta, "10.1.2.3");
                assertNull(noMeta.getCertRequestMeta());
            } finally {
                manager.shutdown();
            }
        }
    }

    private static SSHCertRequest originRequest(String certType) {
        return new SSHCertRequest()
                .setCertRequestData(new SSHCertRequestData().setPrincipals(List.of("vm1")))
                .setCertRequestMeta(new SSHCertRequestMeta().setCertType(certType).setOrigin("10.9.9.9"));
    }

    @Test
    public void testNullPrincipal() throws Exception {
        String csr = "{\"principals\":[\"host1\",null],\"certtype\":\"host\"}";
        assertNull(recordPrincipals(true, csr, null));
        assertNull(SSHCsrConverter.convert(csr.replace("}", ",\"xprincipals\":[\"host1\"]}"), "host"));
        assertNull(SSHCsrConverter.convert("{\"xprincipals\":[null],\"certtype\":\"host\"}", "host"));
        assertNull(SSHCsrConverter.convert("{\"principals\":[null],\"certtype\":\"user\"}", "user"));
    }

    @Test
    public void testAttestedPrincipalsWithoutResolver() throws Exception {
        Map<List<String>, Boolean> principals = Map.of(
                List.of("vm1", "10.1.2.3"), true,
                List.of("vm1", "10.1.2.4"), false,
                List.of("vm1", "host1"), false,
                List.of("vm1", "api.sports.athenz.cloud"), false);
        for (Map.Entry<List<String>, Boolean> entry : principals.entrySet()) {
            String csr = "{\"principals\":[\"" + String.join("\",\"", entry.getKey()) + "\"],\"certtype\":\"host\"}";
            SSHCertRequest request = new SSHCertRequest()
                    .setCertRequestData(new SSHCertRequestData().setPrincipals(entry.getKey()))
                    .setCertRequestMeta(new SSHCertRequestMeta());
            assertEquals(recordPrincipals(true, csr, null, null) != null, entry.getValue().booleanValue(), csr);
            assertEquals(recordPrincipals(true, null, request, null) != null, entry.getValue().booleanValue(), csr);

            // unchanged for other signers: the csr is not validated without
            // a resolver and the certificate request is always rejected

            assertNotNull(recordPrincipals(false, csr, null, null));
            assertNull(recordPrincipals(false, null, request, null));
        }
    }

    @Test
    public void testIPAddressMustBeAttested() throws Exception {
        for (String ip : List.of("10.1.2.3", "10.1.2.4")) {
            String csr = "{\"principals\":[\"host1\",\"" + ip + "\"],\"certtype\":\"host\"}";
            SSHCertRequest request = new SSHCertRequest()
                    .setCertRequestData(new SSHCertRequestData().setPrincipals(List.of("host1", ip)))
                    .setCertRequestMeta(new SSHCertRequestMeta());
            boolean attested = ip.equals("10.1.2.3");
            assertEquals(recordPrincipals(true, csr, null) != null, attested);
            assertEquals(recordPrincipals(true, null, request) != null, attested);

            // other signers follow the setting, which is off by default

            assertEquals(Set.of(recordPrincipals(false, csr, null).split(",")), Set.of("host1", ip));
            assertEquals(Set.of(recordPrincipals(false, null, request).split(",")), Set.of("host1", ip));
        }
    }
}
