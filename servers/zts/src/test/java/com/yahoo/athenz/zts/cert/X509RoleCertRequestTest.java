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

import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.common.server.cert.CertificateDataValidator;
import com.yahoo.athenz.common.server.spiffe.SpiffeUriManager;
import com.yahoo.athenz.zts.utils.ZTSUtils;
import org.mockito.Mockito;
import org.testng.annotations.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.X509Certificate;
import java.util.*;

import static org.testng.Assert.*;

public class X509RoleCertRequestTest {

    final SpiffeUriManager spiffeUriManager = new SpiffeUriManager();
    final CertificateDataValidator certificateDataValidator = null;

    @Test
    public void testX509RoleCertRequest() throws IOException {
        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertNotNull(certReq);

        assertEquals(certReq.getReqRoleDomain(), "coretech");
        assertEquals(certReq.getReqRoleName(), "api");

        // override the values

        certReq.setReqRoleDomain("athenz");
        certReq.setReqRoleName("backend");

        assertEquals(certReq.getReqRoleDomain(), "athenz");
        assertEquals(certReq.getReqRoleName(), "backend");
    }

    @Test
    public void testX509RoleCertRequestCommonNameExceedingRfc5280Limit() throws IOException {
        // the subject CN is 65 characters long, exceeding the RFC 5280 ub-common-name
        // limit of 64. X509RoleCertRequest derives the requested domain and role by
        // splitting the CSR Subject CN on ":role.", so role certificate issuance for
        // long structured role names depends on ZTS continuing to accept a CN above
        // the RFC 5280 bound
        Path path = Paths.get("src/test/resources/role_long_cn.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertNotNull(certReq);

        final String expectedCn = "athenz.prod.platform.monetization:role.prebid-auction-close-admin";
        assertEquals(expectedCn.length(), 65);
        assertEquals(certReq.getCommonName(), expectedCn);
        assertEquals(certReq.getReqRoleDomain(), "athenz.prod.platform.monetization");
        assertEquals(certReq.getReqRoleName(), "prebid-auction-close-admin");
        assertTrue(certReq.validate("sports.api", null, null, Collections.singleton("Athenz"), false, false));
    }

    @Test
    public void testValidateSpiffeRoleCert() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);

        Set<String> orgValues = new HashSet<>();
        orgValues.add("Athenz");

        assertTrue(certReq.validate("sports.api", null, null, orgValues, false, false));
        assertTrue(certReq.validate("sports.api", null, null, orgValues, true, false));
    }

    @Test
    public void testValidateRoleIPAddressNoIPs() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertTrue(certReq.validateIPAddress(null, "10.10.11.12"));
    }

    @Test
    public void testValidateRoleIPAddressNoCert() throws IOException {

        Path path = Paths.get("src/test/resources/role_single_ip.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertTrue(certReq.validateIPAddress(null, "10.11.12.13"));
        assertFalse(certReq.validateIPAddress(null, "10.10.11.12"));
    }

    @Test
    public void testValidateRoleIPAddressCertNoIPs() throws IOException {

        Path path = Paths.get("src/test/resources/role_single_ip.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/athenz.instanceid.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(pem);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertTrue(certReq.validateIPAddress(cert, "10.11.12.13"));
        assertFalse(certReq.validateIPAddress(cert, "10.10.11.12"));
    }

    @Test
    public void testValidateRoleIPAddressCertIPs() throws IOException {

        Path path = Paths.get("src/test/resources/role_single_ip.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/svc_single_ip.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert1 = Crypto.loadX509Certificate(pem);

        path = Paths.get("src/test/resources/svc_multiple_ip.pem");
        pem = new String(Files.readAllBytes(path));
        X509Certificate cert2 = Crypto.loadX509Certificate(pem);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertTrue(certReq.validateIPAddress(cert1, "10.11.12.13"));
        assertTrue(certReq.validateIPAddress(cert2, "10.11.12.13"));
    }

    @Test
    public void testValidateRoleIPAddressCertMultipleIPs() throws IOException {

        Path path = Paths.get("src/test/resources/role_multiple_ip.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/svc_single_ip.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert1 = Crypto.loadX509Certificate(pem);

        path = Paths.get("src/test/resources/svc_multiple_ip.pem");
        pem = new String(Files.readAllBytes(path));
        X509Certificate cert2 = Crypto.loadX509Certificate(pem);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertFalse(certReq.validateIPAddress(cert1, "10.11.12.13"));
        assertTrue(certReq.validateIPAddress(cert2, "10.11.12.13"));
    }

    @Test
    public void testValidateMissingProxyUserUri() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);

        Set<String> orgValues = new HashSet<>();
        orgValues.add("Athenz");

        assertFalse(certReq.validate("sports.api", "proxy.user", null, orgValues, false, false));
    }

    @Test
    public void testValidateNoProxyUserUri() throws IOException {

        Path path = Paths.get("src/test/resources/role_single_ip.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);

        Set<String> orgValues = new HashSet<>();
        orgValues.add("Athenz");

        assertFalse(certReq.validate("athenz.production", "proxy.user", null, orgValues, false, false));
    }

    @Test
    public void testValidateMultipleProxyUserUri() throws IOException {

        Path path = Paths.get("src/test/resources/multiple_proxy_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);

        Set<String> orgValues = new HashSet<>();
        orgValues.add("Athenz");

        assertFalse(certReq.validate("sports.api", "proxy.user", null, orgValues, false, false));
    }

    @Test
    public void testValidateProxyUserUri() throws IOException {

        Path path = Paths.get("src/test/resources/proxy_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);

        Set<String> orgValues = new HashSet<>();
        orgValues.add("Athenz");

        // valid proxy user
        assertTrue(certReq.validate("sports.api", "proxy.user", null, orgValues, false, false));

        // mismatch proxy user
        assertFalse(certReq.validate("sports.api", "proxy2.user", null, orgValues, false, false));
    }

    @Test
    public void testRoleCertValidatePrincipalURINoEmail() throws IOException {

        Path path = Paths.get("src/test/resources/athenz_role_principal_uri.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertTrue(certReq.validate("athenz.production", null, null, null, false, false));
        assertFalse(certReq.validate("athenz.api", null, null, null, false, false));
    }

    @Test
    public void testRoleCertValidatePrincipalURIWithEmail() throws IOException {

        Path path = Paths.get("src/test/resources/athenz_role_principal_uri_email.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertTrue(certReq.validate("athenz.production", null, null, null, false, false));
        assertFalse(certReq.validate("athenz.api", null, null, null, false, false));
    }

    @Test
    public void testRoleCertValidatePrincipalURIWithEmailMismatch() throws IOException {

        Path path = Paths.get("src/test/resources/athenz_role_principal_uri_email_mismatch.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertFalse(certReq.validate("athenz.production", null, null, null, false, false));
        assertFalse(certReq.validate("athenz.api", null, null, null, false, false));
    }

    @Test
    public void testValidateSpiffeURIWithoutTrustDomain() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertTrue(certReq.validateSpiffeURI("coretech", "api"));
        assertFalse(certReq.validateSpiffeURI("coretech", "backend"));
    }

    @Test
    public void testValidateSpiffeURIWithTrustDomain() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role_trust_domain.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertTrue(certReq.validateSpiffeURI("coretech", "api"));
        assertFalse(certReq.validateSpiffeURI("coretech", "backend"));
    }

    @Test
    public void testValidateDnsNamesEmptyDnsNames() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertTrue(certReq.validateDnsNames("sports.api", null, false));
    }

    @Test
    public void testValidateDnsNamesInvalidPrincipalNoDot() throws IOException {

        Path path = Paths.get("src/test/resources/role_single_ip.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        assertFalse(certReq.validateDnsNames("nodotprincipal", null, false));
    }

    @Test
    public void testValidateDnsNamesValidationOffValidDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("api.sports.athenz.cloud");

        assertTrue(certReq.validateDnsNames("sports.api", null, false));
    }

    @Test
    public void testValidateDnsNamesValidationOffInvalidDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("invalid.dns.name");

        assertTrue(certReq.validateDnsNames("sports.api", null, false));
    }

    @Test
    public void testValidateDnsNamesValidationOffMultipleInvalidDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Arrays.asList("invalid1.dns.name", "invalid2.dns.name");

        assertTrue(certReq.validateDnsNames("sports.api", null, false));
    }

    @Test
    public void testValidateDnsNamesValidationOffMixedDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Arrays.asList("api.sports.athenz.cloud", "invalid.dns.name");

        assertTrue(certReq.validateDnsNames("sports.api", null, false));
    }

    @Test
    public void testValidateDnsNamesValidationOnSingleValidDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("api.sports.athenz.cloud");

        assertTrue(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesValidationOnSingleInvalidDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("invalid.dns.name");

        assertFalse(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesValidationOnMultipleDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Arrays.asList("api.sports.athenz.cloud", "extra.dns.athenz.cloud");

        assertFalse(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesValidationOnMultipleValidDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Arrays.asList("api.sports.athenz.cloud", "api.sports.athenz.cloud");

        assertTrue(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesSubdomainPrincipal() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("api.athenz-sub.athenz.cloud");

        assertTrue(certReq.validateDnsNames("athenz.sub.api", null, true));
    }

    @Test
    public void testValidateDnsNamesSubdomainPrincipalMismatch() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("api.athenz-wrong.athenz.cloud");

        assertFalse(certReq.validateDnsNames("athenz.sub.api", null, true));
    }

    @Test
    public void testValidateDnsNamesWithExistingCsrDnsNames() throws IOException {

        Path path = Paths.get("src/test/resources/role_single_ip.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);

        // role_single_ip.csr has DNS names that don't match the default suffix pattern
        // with validation off, should still return true
        assertTrue(certReq.validateDnsNames("athenz.production", null, false));
    }

    @Test
    public void testValidateDnsNamesWithExistingCsrDnsNamesValidationOn() throws IOException {

        Path path = Paths.get("src/test/resources/role_single_ip.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);

        // role_single_ip.csr has 2 DNS names, with validation on and size != 1, should fail
        assertFalse(certReq.validateDnsNames("athenz.production", null, true));
    }

    @Test
    public void testValidateDnsNamesWrongSuffix() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("api.sports.wrong.suffix");

        assertFalse(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesWrongServiceInDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("wrongservice.sports.athenz.cloud");

        assertFalse(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesWrongDomainInDns() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("api.wrongdomain.athenz.cloud");

        assertFalse(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateFailsDnsNames() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("invalid.dns.name");

        Set<String> orgValues = new HashSet<>();
        orgValues.add("Athenz");

        assertFalse(certReq.validate("sports.api", null, null, orgValues, true, false));
    }

    @Test
    public void testValidateDnsNamesWithCertDnsMatch() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/athenz.instanceid.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(pem);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("production.athenz.ostk.athenz.cloud");

        assertTrue(certReq.validateDnsNames("athenz.production", cert, true));
    }

    @Test
    public void testValidateDnsNamesWithCertDnsMatchMultiple() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/athenz.instanceid.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(pem);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Arrays.asList("production.athenz.ostk.athenz.cloud",
                "1001.instanceid.athenz.ostk.athenz.cloud");

        assertTrue(certReq.validateDnsNames("athenz.production", cert, true));
    }

    @Test
    public void testValidateDnsNamesWithCertDnsAndSuffixMatch() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/athenz.instanceid.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(pem);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Arrays.asList("production.athenz.ostk.athenz.cloud",
                "production.athenz.athenz.cloud");

        assertTrue(certReq.validateDnsNames("athenz.production", cert, true));
    }

    @Test
    public void testValidateDnsNamesWithCertDnsNoMatch() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/athenz.instanceid.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(pem);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Collections.singletonList("unknown.dns.name");

        assertFalse(certReq.validateDnsNames("athenz.production", cert, true));
    }

    @Test
    public void testValidateDnsNamesWithCertDnsPartialMatchValidationOn() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/athenz.instanceid.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(pem);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Arrays.asList("production.athenz.ostk.athenz.cloud", "unknown.dns.name");

        assertFalse(certReq.validateDnsNames("athenz.production", cert, true));
    }

    @Test
    public void testValidateDnsNamesWithCertDnsPartialMatchValidationOff() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/athenz.instanceid.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(pem);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);
        certReq.dnsNames = Arrays.asList("production.athenz.ostk.athenz.cloud", "unknown.dns.name");

        assertTrue(certReq.validateDnsNames("athenz.production", cert, false));
    }

    @Test
    public void testValidateDnsNamesWithCertificateDataValidatorAccepts() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        // the CSR has CN "coretech:role.api", so reqRoleDomain=coretech and reqRoleName=api

        CertificateDataValidator validator = Mockito.mock(CertificateDataValidator.class);
        Mockito.when(validator.validateRoleCertSanDnsName("coretech", "api", "sports.api",
                "custom.dns.name", ZTSUtils.ZTS_CERT_DNS_SUFFIX)).thenReturn(true);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, validator);
        certReq.dnsNames = Collections.singletonList("custom.dns.name");

        // even with validation on, the validator accepts the dns name, so it passes

        assertTrue(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesWithCertificateDataValidatorRejects() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        CertificateDataValidator validator = Mockito.mock(CertificateDataValidator.class);
        Mockito.when(validator.validateRoleCertSanDnsName("coretech", "api", "sports.api",
                "invalid.dns.name", ZTSUtils.ZTS_CERT_DNS_SUFFIX)).thenReturn(false);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, validator);
        certReq.dnsNames = Collections.singletonList("invalid.dns.name");

        // validator rejects the dns name and validation is on, so it fails

        assertFalse(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesWithCertificateDataValidatorRejectsValidationOff() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        CertificateDataValidator validator = Mockito.mock(CertificateDataValidator.class);
        Mockito.when(validator.validateRoleCertSanDnsName("coretech", "api", "sports.api",
                "invalid.dns.name", ZTSUtils.ZTS_CERT_DNS_SUFFIX)).thenReturn(false);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, validator);
        certReq.dnsNames = Collections.singletonList("invalid.dns.name");

        // validator rejects but validation is off, so it still passes

        assertTrue(certReq.validateDnsNames("sports.api", null, false));
    }

    @Test
    public void testValidateDnsNamesWithCertificateDataValidatorMixed() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        // first dns name matches the default prefix pattern (api.sports.athenz.cloud);
        // second one only passes because the validator accepts it

        CertificateDataValidator validator = Mockito.mock(CertificateDataValidator.class);
        Mockito.when(validator.validateRoleCertSanDnsName("coretech", "api", "sports.api",
                "custom.dns.name", ZTSUtils.ZTS_CERT_DNS_SUFFIX)).thenReturn(true);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, validator);
        certReq.dnsNames = Arrays.asList("api.sports.athenz.cloud", "custom.dns.name");

        assertTrue(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesWithCertificateDataValidatorOneRejected() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        // first dns name is accepted by the validator, second one is rejected

        CertificateDataValidator validator = Mockito.mock(CertificateDataValidator.class);
        Mockito.when(validator.validateRoleCertSanDnsName("coretech", "api", "sports.api",
                "accepted.dns.name", ZTSUtils.ZTS_CERT_DNS_SUFFIX)).thenReturn(true);
        Mockito.when(validator.validateRoleCertSanDnsName("coretech", "api", "sports.api",
                "rejected.dns.name", ZTSUtils.ZTS_CERT_DNS_SUFFIX)).thenReturn(false);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, validator);
        certReq.dnsNames = Arrays.asList("accepted.dns.name", "rejected.dns.name");

        assertFalse(certReq.validateDnsNames("sports.api", null, true));
    }

    @Test
    public void testValidateDnsNamesWithCertificateDataValidatorAfterCertDnsMatch() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        path = Paths.get("src/test/resources/athenz.instanceid.pem");
        String pem = new String(Files.readAllBytes(path));
        X509Certificate cert = Crypto.loadX509Certificate(pem);

        // the first dns name matches a SAN from the principal certificate;
        // the second one is only accepted via the certificate data validator

        CertificateDataValidator validator = Mockito.mock(CertificateDataValidator.class);
        Mockito.when(validator.validateRoleCertSanDnsName("coretech", "api", "athenz.production",
                "custom.dns.name", ZTSUtils.ZTS_CERT_DNS_SUFFIX)).thenReturn(true);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, validator);
        certReq.dnsNames = Arrays.asList("production.athenz.ostk.athenz.cloud", "custom.dns.name");

        assertTrue(certReq.validateDnsNames("athenz.production", cert, true));
    }

    @Test
    public void testValidateDnsNamesCertificateDataValidatorNotCalledWhenPrefixMatches() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        // the validator would reject everything, but the dns name already matches
        // the default <service>.<domain>.<suffix> pattern so the validator is never invoked

        CertificateDataValidator validator = Mockito.mock(CertificateDataValidator.class);
        Mockito.when(validator.validateRoleCertSanDnsName(Mockito.anyString(), Mockito.anyString(),
                Mockito.anyString(), Mockito.anyString(), Mockito.anyList())).thenReturn(false);

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, validator);
        certReq.dnsNames = Collections.singletonList("api.sports.athenz.cloud");

        assertTrue(certReq.validateDnsNames("sports.api", null, true));

        Mockito.verify(validator, Mockito.never()).validateRoleCertSanDnsName(Mockito.anyString(),
                Mockito.anyString(), Mockito.anyString(), Mockito.anyString(), Mockito.anyList());
    }

    @Test
    public void testValidateUnknownUriSchemeNoEnforcement() throws IOException {

        Path path = Paths.get("src/test/resources/spiffe_role.csr");
        String csr = new String(Files.readAllBytes(path));

        X509RoleCertRequest certReq = new X509RoleCertRequest(csr, spiffeUriManager, certificateDataValidator);

        Set<String> orgValues = new HashSet<>();
        orgValues.add("Athenz");

        // inject an unknown URI to simulate a CSR with unexpected URI schemes
        certReq.uris = Arrays.asList(
                "spiffe://trust-domain/ns/athenz/ra/api",
                "https://unknown.example.com"
        );

        // without enforcement, unknown URIs are logged but request is allowed
        assertTrue(certReq.validate("sports.api", null, null, orgValues, false, false));

        // with enforcement, unknown URIs cause failure
        assertFalse(certReq.validate("sports.api", null, null, orgValues, false, true));
    }
}
