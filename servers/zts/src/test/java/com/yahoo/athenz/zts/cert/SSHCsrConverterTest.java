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
import com.yahoo.athenz.zts.SSHCertificate;
import com.yahoo.athenz.zts.SSHCertificates;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.testng.annotations.Test;

import java.util.Collections;
import java.util.List;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;

public class SSHCsrConverterTest {

    private static final String SIA_HOST_CSR = "{\"principals\":[\"api.sports.athenz.cloud\"],\"pubkey\":\"key\","
            + "\"reqip\":\"10.1.2.3\",\"requser\":\"sports.api\",\"certtype\":\"host\",\"transid\":\"1234\","
            + "\"ips\":[\"10.1.2.3\"],\"command\":\"ls\",\"other\":1}";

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
            manager.setSSHSigner(signer);
            SSHCertRecord record = new SSHCertRecord();
            record.setService("sports.api");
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

        String userCsr = "{\"principals\":[\"joe\"],\"certtype\":\"user\"}";
        assertTrue(SSHCsrConverter.convert(userCsr, "user").equals(signedRequest(true, true, userCsr, "user")));
    }
}
