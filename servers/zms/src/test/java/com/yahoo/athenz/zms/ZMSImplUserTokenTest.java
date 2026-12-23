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
package com.yahoo.athenz.zms;

import com.yahoo.athenz.auth.Principal;
import com.yahoo.athenz.auth.ServerPrivateKey;
import com.yahoo.athenz.auth.token.PrincipalToken;
import com.yahoo.athenz.common.server.debug.DebugUserAuthority;
import com.yahoo.athenz.zms.config.AuthorizedServices;
import org.mockito.MockedConstruction;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.util.List;
import java.util.Set;

import static com.yahoo.athenz.zms.ZMSConsts.*;
import static org.mockito.Mockito.*;
import static org.testng.Assert.*;

public class ZMSImplUserTokenTest {

    private static final String ORIGIN = "https://app.example.com";
    private ZMSImpl zms;
    private RsrcCtxWrapper ctx;

    @BeforeMethod
    public void setUp() {
        AuthorizedServices services = mock(AuthorizedServices.class);
        when(services.contains("")).thenReturn(true);
        when(services.contains("coretech.storage")).thenReturn(true);
        when(services.contains("coretech.index")).thenReturn(true);
        zms = mock(ZMSImpl.class, CALLS_REAL_METHODS);
        zms.corsOriginList = Set.of(ORIGIN);
        zms.authorizedServicesManager = mock(AuthorizedServicesManager.class);
        when(zms.authorizedServicesManager.getAuthorizedServices()).thenReturn(services);
        zms.userDomain = "user";
        zms.privateKey = mock(ServerPrivateKey.class);

        Principal principal = mock(Principal.class);
        when(principal.getName()).thenReturn("george");
        when(principal.getAuthority()).thenReturn(new DebugUserAuthority());
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(HTTP_ORIGIN, ORIGIN);
        ctx = mock(RsrcCtxWrapper.class);
        when(ctx.principal()).thenReturn(principal);
        when(ctx.request()).thenReturn(request);
        when(ctx.response()).thenReturn(new MockHttpServletResponse());
    }

    private MockedConstruction<PrincipalToken.Builder> mockTokenBuilders() {
        return mockConstruction(PrincipalToken.Builder.class, withSettings().defaultAnswer(RETURNS_SELF),
                (builder, context) -> when(builder.build()).thenReturn(mock(PrincipalToken.class)));
    }

    @DataProvider
    public Object[][] invalidServices() {
        return new Object[][] {
            {""}, {","}, {",,"}, {",coretech.storage"}, {"coretech.storage,"},
            {"coretech.storage,,coretech.index"}, {"coretech.storage,unknown"}
        };
    }

    @Test(dataProvider = "invalidServices")
    public void testGetRejectsInvalidServices(String services) {
        try (var builders = mockTokenBuilders()) {
            ResourceException ex = expectThrows(ResourceException.class,
                    () -> zms.getUserToken(ctx, "george", services, null));
            assertEquals(ex.getCode(), 401);
            assertTrue(builders.constructed().isEmpty());
            assertNull(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_ORIGIN));
            assertNull(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_CREDENTIALS));
        }
    }

    @Test(dataProvider = "invalidServices")
    public void testOptionsRejectsInvalidServices(String services) {
        ResourceException ex = expectThrows(ResourceException.class,
                () -> zms.optionsUserToken(ctx, "george", services));
        assertEquals(ex.getCode(), 400);
        assertNull(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_ORIGIN));
        assertNull(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_CREDENTIALS));
    }

    @Test
    public void testGetWithoutServicesOmitsCors() {
        try (var builders = mockTokenBuilders()) {
            zms.getUserToken(ctx, "george", null, null);
            verify(builders.constructed().get(0)).authorizedServices(null);
            assertNull(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_ORIGIN));
            assertNull(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_CREDENTIALS));
        }
    }

    @Test
    public void testGetWithAuthorizedServicesAllowsCors() {
        try (var builders = mockTokenBuilders()) {
            zms.getUserToken(ctx, "george", "coretech.storage,coretech.index", null);
            verify(builders.constructed().get(0)).authorizedServices(List.of("coretech.storage", "coretech.index"));
            assertEquals(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_ORIGIN), ORIGIN);
            assertEquals(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_CREDENTIALS), "true");
        }
    }

    @Test
    public void testOptionsWithAuthorizedServiceAllowsCors() {
        zms.optionsUserToken(ctx, "george", "coretech.storage");
        assertEquals(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_ORIGIN), ORIGIN);
        assertEquals(ctx.response().getHeader(HTTP_ACCESS_CONTROL_ALLOW_CREDENTIALS), "true");
    }
}
