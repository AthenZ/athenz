/*
 * Copyright The Athenz Authors
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.yahoo.athenz.zms;

import com.yahoo.athenz.auth.Authorizer;
import com.yahoo.athenz.auth.Principal;
import com.yahoo.athenz.common.server.util.config.dynamic.DynamicConfigBoolean;
import com.yahoo.athenz.zms.provider.ServiceProviderManager;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.util.List;

import static org.mockito.Mockito.*;
import static org.testng.Assert.*;

public class ZMSImplProviderEndpointTest {

    private ZMSImpl zms;
    private RsrcCtxWrapper ctx;

    @BeforeMethod
    public void setUp() {
        zms = mock(ZMSImpl.class, CALLS_REAL_METHODS);
        zms.readOnlyMode = new DynamicConfigBoolean(false);
        zms.providerEndpoints = List.of(".example.com");
        zms.dbService = mock(DBService.class);
        ctx = mock(RsrcCtxWrapper.class);
        Principal principal = mock(Principal.class);
        when(ctx.principal()).thenReturn(principal);
        doNothing().when(zms).validate(any(), anyString(), anyString());
        doReturn(true).when(zms).isAllowedSystemAccess(principal, "update",
                "sys.auth:meta.service.providerendpoint.test");
        doReturn(true).when(zms).isAllowedSystemAccess(principal, "update", "sys.auth:meta.service.clientid.test");
        doReturn(false).when(zms).isAllowedSystemAccess(principal, "update",
                "sys.auth:meta.service.providerendpoint.other");
    }

    @Test
    public void testRejectedEndpointDoesNotReachProviderCache() throws ReflectiveOperationException {
        ServiceIdentity service = new ServiceIdentity().setName("test.provider");
        when(zms.dbService.executePutServiceIdentitySystemMeta(eq(ctx), eq("test"), eq("provider"),
                any(), eq("providerendpoint"), eq("audit"), anyString())).thenAnswer(invocation -> {
            ServiceIdentitySystemMeta meta = invocation.getArgument(3);
            return service.setProviderEndpoint(meta.getProviderEndpoint());
        });
        String allowed = "https://provider.example.com";
        zms.putServiceIdentitySystemMeta(ctx, "test", "provider", "providerendpoint", "audit",
                new ServiceIdentitySystemMeta().setProviderEndpoint(allowed));

        ServiceIdentitySystemMeta rejected = new ServiceIdentitySystemMeta()
                .setProviderEndpoint("https://outside.example.org");
        ResourceException ex = expectThrows(ResourceException.class, () ->
                zms.putServiceIdentitySystemMeta(ctx, "test", "provider", "providerendpoint", "audit", rejected));
        assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
        assertEquals(service.getProviderEndpoint(), allowed);

        Role role = new Role().setRoleMembers(List.of(new RoleMember().setMemberName(service.getName())));
        when(zms.dbService.getRole(anyString(), anyString(), eq(false), eq(true), eq(false))).thenReturn(role);
        when(zms.dbService.getServiceIdentity("test", "provider", true)).thenReturn(service);

        // The constructor refreshes the cache. Keep the shared singleton untouched.
        var constructor = ServiceProviderManager.class.getDeclaredConstructor(DBService.class, Authorizer.class);
        constructor.setAccessible(true);
        ServiceProviderManager manager = constructor.newInstance(zms.dbService, mock(Authorizer.class));
        try {
            var cachedProvider = manager.getServiceProvidersWithEndpoints().get(service.getName());
            assertNotNull(cachedProvider);
            assertEquals(cachedProvider.getProviderEndpoint(), allowed);
        } finally {
            manager.shutdown();
        }
    }

    @Test
    public void testInvalidEndpointRejectedBeforeWrite() {
        ServiceIdentitySystemMeta meta = new ServiceIdentitySystemMeta().setProviderEndpoint("invalid");
        ResourceException ex = expectThrows(ResourceException.class, () ->
                zms.putServiceIdentitySystemMeta(ctx, "test", "provider", "providerEndpoint", "audit", meta));
        assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
        verifyNoInteractions(zms.dbService);
    }

    @Test
    public void testAuthorizationPrecedesEndpointValidation() {
        ServiceIdentitySystemMeta meta = new ServiceIdentitySystemMeta()
                .setProviderEndpoint("https://outside.example.org");
        ResourceException ex = expectThrows(ResourceException.class, () ->
                zms.putServiceIdentitySystemMeta(ctx, "other", "provider", "providerendpoint", "audit", meta));
        assertEquals(ex.getCode(), ResourceException.FORBIDDEN);
        verifyNoInteractions(zms.dbService);
    }

    @DataProvider
    public Object[][] validEndpoints() {
        return new Object[][] {
                {null, "https://outside.example.org"},
                {".example.com", null},
                {".example.com", ""},
                {".example.com", "https://localhost"},
                {".example.com", "class://com.example.Provider"}
        };
    }

    @Test(dataProvider = "validEndpoints")
    public void testAllowedEndpointOrRemoval(String domain, String endpoint) {
        zms.providerEndpoints = domain == null ? null : List.of(domain);
        ServiceIdentitySystemMeta meta = new ServiceIdentitySystemMeta().setProviderEndpoint(endpoint);
        zms.putServiceIdentitySystemMeta(ctx, "test", "provider", "providerendpoint", "audit", meta);
        verify(zms.dbService).executePutServiceIdentitySystemMeta(eq(ctx), eq("test"), eq("provider"),
                eq(meta), eq("providerendpoint"), eq("audit"), anyString());
    }

    @Test
    public void testOtherAttributesIgnoreProviderEndpoint() {
        ServiceIdentitySystemMeta meta = new ServiceIdentitySystemMeta().setClientId("client")
                .setProviderEndpoint("https://outside.example.org");
        zms.putServiceIdentitySystemMeta(ctx, "test", "provider", "clientid", "audit", meta);
        verify(zms.dbService).executePutServiceIdentitySystemMeta(eq(ctx), eq("test"), eq("provider"),
                eq(meta), eq("clientid"), eq("audit"), anyString());
    }
}
