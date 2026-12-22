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

import com.yahoo.athenz.auth.Authority;
import com.yahoo.athenz.common.metrics.Metric;
import com.yahoo.athenz.common.server.util.ServletRequestUtil;
import com.yahoo.athenz.common.server.util.config.dynamic.DynamicConfigBoolean;
import jakarta.servlet.http.HttpServletRequest;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import static org.mockito.Mockito.*;
import static org.testng.Assert.*;

public class ZTSImplIssuanceRequestTest {

    private ZTSImpl zts;

    @BeforeMethod
    public void setup() {
        zts = mock(ZTSImpl.class, CALLS_REAL_METHODS);
        zts.metric = mock(Metric.class);
        zts.readOnlyMode = new DynamicConfigBoolean(false);
        zts.userDomain = "user";
        zts.userAuthority = mock(Authority.class);
        zts.userCertProvider = "user-provider";
        zts.externalMemberCertProvider = "member-provider";
        zts.secureRequestsOnly = true;
        zts.httpsPort = 8443;
        zts.statusPort = 8444;
        zts.oidcPort = 8445;
    }

    @DataProvider
    public Object[][] connectors() {
        return new Object[][] {
                {false, 8080, "request must be over TLS"},
                {true, 8444, "incorrect port number for a non-status request"},
                {true, 8445, "incorrect port number for a non-oidc request"},
                {true, 8443, "Missing or malformed"}
        };
    }

    private ResourceContext context(String api, boolean secure, int port) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.isSecure()).thenReturn(secure);
        when(request.getAttribute(ServletRequestUtil.CONNECTOR_PORT_ATTRIBUTE)).thenReturn(port);
        RsrcCtxWrapper ctx = mock(RsrcCtxWrapper.class);
        when(ctx.getApiName()).thenReturn(api);
        when(ctx.request()).thenReturn(request);
        return ctx;
    }

    // Only an allowed connector should reach the check for a missing request body.
    private void assertRequestError(String message, ThrowingRunnable call) {
        ResourceException error = expectThrows(ResourceException.class, call);
        assertEquals(error.getCode(), ResourceException.BAD_REQUEST);
        String actual = error.getData(ResourceError.class).message;
        assertTrue(actual.contains(message), actual);
    }

    @Test(dataProvider = "connectors")
    public void testExternalCredentials(boolean secure, int port, String message) {
        ResourceContext ctx = context("postExternalCredentialsRequest", secure, port);
        assertRequestError(message, () -> zts.postExternalCredentialsRequest(ctx, "gcp", "domain", null));
    }

    @Test(dataProvider = "connectors")
    public void testUserCertificate(boolean secure, int port, String message) {
        ResourceContext ctx = context("postUserCertificateRequest", secure, port);
        assertRequestError(message, () -> zts.postUserCertificateRequest(ctx, null));
    }

    @Test(dataProvider = "connectors")
    public void testExternalMemberCertificate(boolean secure, int port, String message) {
        ResourceContext ctx = context("postExternalMemberCertificateRequest", secure, port);
        assertRequestError(message, () -> zts.postExternalMemberCertificateRequest(ctx, null));
    }

    @Test
    public void testAllowedExternalCredentialsRequestDelegatesToIssuer() {
        ResourceContext ctx = context("postExternalCredentialsRequest", true, zts.httpsPort);
        ExternalCredentialsRequest request = new ExternalCredentialsRequest();
        ExternalCredentialsResponse response = new ExternalCredentialsResponse();
        doReturn(response).when(zts).issueExternalCredentials(ctx, "gcp", "domain", request);

        assertSame(zts.postExternalCredentialsRequest(ctx, "gcp", "domain", request), response);
    }

    @Test
    public void testInstanceProviderHasNoServletRequest() {
        InstanceExternalCredentialsProvider provider = new InstanceExternalCredentialsProvider(
                "domain.service", zts::issueExternalCredentials);
        assertRequestError("Missing or malformed ExternalCredentialsRequest",
                () -> provider.getExternalCredentials("gcp", "domain", null));
    }
}
