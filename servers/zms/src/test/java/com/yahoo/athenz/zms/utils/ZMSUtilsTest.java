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
package com.yahoo.athenz.zms.utils;

import com.yahoo.athenz.auth.Authority;
import com.yahoo.athenz.auth.Principal;
import com.yahoo.athenz.auth.impl.SimplePrincipal;
import com.yahoo.athenz.common.ServerCommonConsts;
import com.yahoo.athenz.common.metrics.Metric;
import com.yahoo.athenz.common.server.ServerResourceException;
import com.yahoo.athenz.common.server.log.AuditLogMsgBuilder;
import com.yahoo.athenz.common.server.log.AuditLogger;
import com.yahoo.athenz.common.server.log.AuditLoggerFactory;
import com.yahoo.athenz.common.server.log.impl.DefaultAuditLoggerFactory;
import com.yahoo.athenz.zms.*;
import com.yahoo.athenz.zms.config.AuditTemplate;
import com.yahoo.rdl.Timestamp;
import com.yahoo.rdl.Validator;
import jakarta.servlet.http.HttpServletRequestWrapper;
import org.mockito.Mockito;
import org.testng.annotations.Test;

import java.util.*;
import java.util.concurrent.TimeUnit;

import static com.yahoo.athenz.zms.utils.ZMSUtils.emptyIfNull;
import static org.mockito.ArgumentMatchers.anyString;
import static org.testng.Assert.*;

public class ZMSUtilsTest {

    @Test
    public void testZMSUtils() {
        new ZMSUtils();
    }

    @Test
    public void testRemoveDomainPrefix() {
        assertEquals(ZMSUtils.removeDomainPrefix("role1", "domain1", "role."), "role1");
        assertEquals(ZMSUtils.removeDomainPrefix("domain1:role.role1", "domain1", "role."), "role1");
        assertEquals(ZMSUtils.removeDomainPrefix("domain1:role.role1", "domain2", "role."), "domain1:role.role1");
        assertEquals(ZMSUtils.removeDomainPrefix("domain1:role.role1", "domain1", "policy."), "domain1:role.role1");
        assertEquals(ZMSUtils.removeDomainPrefix("domain1:policy.policy1", "domain1", "policy."), "policy1");
    }

    @Test
    public void testGetTenantResourceGroupRolePrefix() {

        assertEquals(ZMSUtils.getTenantResourceGroupRolePrefix("storage", "sports.api", null),
                "storage.tenant.sports.api.");
        assertEquals(ZMSUtils.getTenantResourceGroupRolePrefix("storage", "sports.api", ""),
                "storage.tenant.sports.api.res_group.");
        assertEquals(ZMSUtils.getTenantResourceGroupRolePrefix("storage", "sports.api", "Group1"),
                "storage.tenant.sports.api.res_group.Group1.");
    }

    @Test
    public void testGetTrustedResourceGroupRolePrefix() {
        assertEquals(ZMSUtils.getTrustedResourceGroupRolePrefix("coretech", "storage", "sports.api", null),
                "coretech:role.storage.tenant.sports.api.");
        assertEquals(ZMSUtils.getTrustedResourceGroupRolePrefix("coretech", "storage", "sports.api", ""),
                "coretech:role.storage.tenant.sports.api.");
        assertEquals(ZMSUtils.getTrustedResourceGroupRolePrefix("coretech", "storage", "sports.api", "group1"),
                "coretech:role.storage.tenant.sports.api.res_group.group1.");
    }

    @Test
    public void testGetProviderResourceGroupRolePrefix() {
        assertEquals(ZMSUtils.getProviderResourceGroupRolePrefix("sports", "hosted", "hockey"),
                "sports.hosted.res_group.hockey.");
        assertEquals(ZMSUtils.getProviderResourceGroupRolePrefix("sports", "hosted", null),
                "sports.hosted.");
        assertEquals(ZMSUtils.getProviderResourceGroupRolePrefix("sports", "hosted", ""),
                "sports.hosted.");
    }

    @Test
    public void testParseBoolean() {
        assertTrue(ZMSUtils.parseBoolean(null, true));
        assertFalse(ZMSUtils.parseBoolean(null, false));
        assertTrue(ZMSUtils.parseBoolean("", true));
        assertFalse(ZMSUtils.parseBoolean("", false));
        assertTrue(ZMSUtils.parseBoolean("true", false));
        assertFalse(ZMSUtils.parseBoolean("false", true));
        assertFalse(ZMSUtils.parseBoolean("unknown", false));
    }

    @Test
    public void testAddAssertion() {

        Policy policy = new Policy();
        ZMSUtils.addAssertion(policy, "service", "update", "writers", AssertionEffect.ALLOW);
        ZMSUtils.addAssertion(policy, "table", "delete", "writers", AssertionEffect.DENY);

        assertEquals(policy.getAssertions().size(), 2);
        Assertion assertion = policy.getAssertions().get(1);
        assertEquals(assertion.getResource(), "table");
        assertEquals(assertion.getRole(), "writers");
        assertEquals(assertion.getAction(), "delete");
        assertEquals(assertion.getEffect(), AssertionEffect.DENY);
    }

    @Test
    public void testRemoveDomainPrefixForService() {

        assertEquals(ZMSUtils.removeDomainPrefixForService("athenz.api", "athenz"), "api");
        assertEquals(ZMSUtils.removeDomainPrefixForService("athenz.dev.api", "athenz.dev"), "api");
        assertEquals(ZMSUtils.removeDomainPrefixForService("athenz.dev.api", "athenz"), "dev.api");
        assertEquals(ZMSUtils.removeDomainPrefixForService("athenz.api", "coretech"), "athenz.api");
    }

    @Test
    public void testGetAudtLogMsgBuilder() {

        List<String> roles = Arrays.asList("role1", "role2");
        Principal principal = SimplePrincipal.create("athenz", "creds", roles, null);
        RsrcCtxWrapper ctx = Mockito.mock(RsrcCtxWrapper.class);
        Mockito.when(ctx.principal()).thenReturn(principal);
        HttpServletRequestWrapper request = Mockito.mock(HttpServletRequestWrapper.class);
        Mockito.when(ctx.request()).thenReturn(request);
        Mockito.when(request.getRemoteAddr()).thenReturn("10.11.12.13");

        AuditLoggerFactory factory = new DefaultAuditLoggerFactory();
        AuditLogger auditLogger = factory.create();

        AuditLogMsgBuilder msgBuilder = ZMSUtils.getAuditLogMsgBuilder(ctx, auditLogger, "athenz",
                "audit-ref", "unit-test", "putRole");
        assertNotNull(msgBuilder);
        assertTrue(msgBuilder.who().contains("who-roles=[role1, role2]"), msgBuilder.who());
    }

    @Test
    public void testExtractRoleName() {

        assertEquals(ZMSUtils.extractRoleName("my-domain1", "my-domain1:role.role1"), "role1");
        assertEquals(ZMSUtils.extractRoleName("my-domain1", "my-domain1:role.role1.role2"), "role1.role2");

        // invalid roles names
        assertNull(ZMSUtils.extractRoleName("my-domain1", "my-domain1:role1"));
        assertNull(ZMSUtils.extractRoleName("my-domain1", "my-domain2:role.role1"));
        assertNull(ZMSUtils.extractRoleName("my-domain1", "my-domain11:role.role1"));
        assertNull(ZMSUtils.extractRoleName("my-domain1", ":role.role1"));
        assertNull(ZMSUtils.extractRoleName("my-domain1", "role1"));
        assertNull(ZMSUtils.extractRoleName("my-domain1", "role1.role2"));
    }

    @Test
    public void testExtractEntityName() {

        assertEquals(ZMSUtils.extractEntityName("my-domain1", "my-domain1:entity.entity1"), "entity1");
        assertEquals(ZMSUtils.extractEntityName("my-domain1", "my-domain1:entity.entity1.entity2"), "entity1.entity2");

        // invalid entity names
        assertNull(ZMSUtils.extractEntityName("my-domain1", "my-domain1:entity1"));
        assertNull(ZMSUtils.extractEntityName("my-domain1", "my-domain2:entity.entity1"));
        assertNull(ZMSUtils.extractEntityName("my-domain1", "my-domain11:entity.entity1"));
        assertNull(ZMSUtils.extractEntityName("my-domain1", ":entity.entity1"));
        assertNull(ZMSUtils.extractEntityName("my-domain1", "entity1"));
        assertNull(ZMSUtils.extractEntityName("my-domain1", "entity1.entity2"));
    }

    @Test
    public void testExtractServiceName() {

        assertEquals(ZMSUtils.extractServiceName("my-domain1", "my-domain1.service1"), "service1");
        assertEquals(ZMSUtils.extractServiceName("my-domain1.domain2", "my-domain1.domain2.service1"), "service1");

        // invalid service names
        assertNull(ZMSUtils.extractServiceName("my-domain1", "my-domain1:service1"));
        assertNull(ZMSUtils.extractServiceName("my-domain1", "my-domain2.service1"));
        assertNull(ZMSUtils.extractServiceName("my-domain1", "my-domain11:service.service1"));
        assertNull(ZMSUtils.extractServiceName("my-domain1", ".service1"));
        assertNull(ZMSUtils.extractServiceName("my-domain1", "service1"));
        assertNull(ZMSUtils.extractServiceName("my-domain1", "service1.service2"));
    }

    @Test
    public void testExtractPolicyName() {

        assertEquals(ZMSUtils.extractPolicyName("my-domain1", "my-domain1:policy.policy1"), "policy1");
        assertEquals(ZMSUtils.extractPolicyName("my-domain1", "my-domain1:policy.policy1.policy2"), "policy1.policy2");

        // invalid policies names
        assertNull(ZMSUtils.extractPolicyName("my-domain1", "my-domain1:policy1"));
        assertNull(ZMSUtils.extractPolicyName("my-domain1", "my-domain2:policy.policy1"));
        assertNull(ZMSUtils.extractPolicyName("my-domain1", "my-domain11:policy.policy1"));
        assertNull(ZMSUtils.extractPolicyName("my-domain1", ":policy.policy1"));
        assertNull(ZMSUtils.extractPolicyName("my-domain1", "policy1"));
        assertNull(ZMSUtils.extractPolicyName("my-domain1", "policy1.policy2"));
    }

    @Test
    public void testIsUserAuthorityFilterValid() {

        StringBuilder failedAuthorityFilter = new StringBuilder();
        Authority mockAuthority = Mockito.mock(Authority.class);
        Mockito.when(mockAuthority.isAttributeSet("user.john", "contractor")).thenReturn(true);
        Mockito.when(mockAuthority.isAttributeSet("user.john", "employee")).thenReturn(false);
        Mockito.when(mockAuthority.isAttributeSet("user.john", "local")).thenReturn(true);
        Mockito.when(mockAuthority.isAttributeRevocable(anyString())).thenReturn(true);

        // non-users are always false
        failedAuthorityFilter.setLength(0);
        assertFalse(ZMSUtils.isUserAuthorityFilterValid(mockAuthority, Set.of("filterList"), "athenz.test",
                failedAuthorityFilter));
        assertEquals(failedAuthorityFilter.toString(), "filterList");

        // single filter value
        failedAuthorityFilter.setLength(0);
        assertTrue(ZMSUtils.isUserAuthorityFilterValid(mockAuthority, Set.of("contractor"), "user.john",
                failedAuthorityFilter));
        assertEquals(failedAuthorityFilter.length(), 0);

        failedAuthorityFilter.setLength(0);
        assertFalse(ZMSUtils.isUserAuthorityFilterValid(mockAuthority, Set.of("employee"), "user.john",
                failedAuthorityFilter));
        assertEquals(failedAuthorityFilter.toString(), "employee");

        // passing null for the filter authority failure

        assertTrue(ZMSUtils.isUserAuthorityFilterValid(mockAuthority, Set.of("contractor"), "user.john", null));
        assertFalse(ZMSUtils.isUserAuthorityFilterValid(mockAuthority, Set.of("employee"), "user.john", null));

        // multiple values
        failedAuthorityFilter.setLength(0);
        assertTrue(ZMSUtils.isUserAuthorityFilterValid(mockAuthority,
                Set.of("contractor", "local"), "user.john", failedAuthorityFilter));
        assertEquals(failedAuthorityFilter.length(), 0);

        failedAuthorityFilter.setLength(0);
        assertTrue(ZMSUtils.isUserAuthorityFilterValid(mockAuthority,
                Set.of("local", "contractor"), "user.john", failedAuthorityFilter));
        assertEquals(failedAuthorityFilter.length(), 0);

        failedAuthorityFilter.setLength(0);
        assertFalse(ZMSUtils.isUserAuthorityFilterValid(mockAuthority,
                Set.of("local", "contractor", "employee"), "user.john", failedAuthorityFilter));
        assertEquals(failedAuthorityFilter.toString(), "employee");

        failedAuthorityFilter.setLength(0);
        assertFalse(ZMSUtils.isUserAuthorityFilterValid(mockAuthority,
                Set.of("local", "employee" , "contractor"), "user.john", failedAuthorityFilter));
        assertEquals(failedAuthorityFilter.toString(), "employee");

        failedAuthorityFilter.setLength(0);
        assertFalse(ZMSUtils.isUserAuthorityFilterValid(mockAuthority,
                Set.of("employee", "contractor"), "user.john", failedAuthorityFilter));
        assertEquals(failedAuthorityFilter.toString(), "employee");

        // passing null for the filter name
        assertFalse(ZMSUtils.isUserAuthorityFilterValid(mockAuthority,
                Set.of("local", "employee" , "contractor"), "user.john", null));
        assertFalse(ZMSUtils.isUserAuthorityFilterValid(mockAuthority,
                Set.of("employee", "contractor"), "user.john", null));
    }

    @Test
    public void testCombineUserAuthorityFilters() {

        assertNull(ZMSUtils.combineUserAuthorityFilters(null, null));
        assertNull(ZMSUtils.combineUserAuthorityFilters(null, ""));
        assertNull(ZMSUtils.combineUserAuthorityFilters("", null));
        assertNull(ZMSUtils.combineUserAuthorityFilters("", ""));

        assertEquals(ZMSUtils.combineUserAuthorityFilters("role", null), "role");
        assertEquals(ZMSUtils.combineUserAuthorityFilters("role", ""), "role");

        assertEquals(ZMSUtils.combineUserAuthorityFilters(null, "domain"), "domain");
        assertEquals(ZMSUtils.combineUserAuthorityFilters("", "domain"), "domain");

        assertEquals(ZMSUtils.combineUserAuthorityFilters("role", "domain"), "role,domain");
        assertEquals(ZMSUtils.combineUserAuthorityFilters("same", "same"), "same,same");
    }

    @Test
    public void testUserAuthorityAttrPresent() {

        // empty role filter cases

        assertFalse(ZMSUtils.userAuthorityAttrMissing((String) null, "test1"));
        assertFalse(ZMSUtils.userAuthorityAttrMissing("", "test1"));

        // if role filter is not empty but group is - then failure

        assertTrue(ZMSUtils.userAuthorityAttrMissing("test1", null));
        assertTrue(ZMSUtils.userAuthorityAttrMissing("test1", ""));

        // values match

        assertFalse(ZMSUtils.userAuthorityAttrMissing("test1", "test1"));
        assertFalse(ZMSUtils.userAuthorityAttrMissing("test1,test2", "test1,test2"));

        // array value match

        assertFalse(ZMSUtils.userAuthorityAttrMissing("test2,test3,test1", "test1,test3,test2"));

        // subset values match

        assertFalse(ZMSUtils.userAuthorityAttrMissing("test2,test3", "test1,test3,test2"));
        assertFalse(ZMSUtils.userAuthorityAttrMissing("test3", "test1,test3,test2"));

        // mismatch values

        assertTrue(ZMSUtils.userAuthorityAttrMissing("test1", "test2"));
        assertTrue(ZMSUtils.userAuthorityAttrMissing("test2,test3,test1", "test4,test3,test2"));
    }

    @Test
    public void testEmitMonmetricError() {

        Metric savedMetric = ZMSImpl.metric;
        assertFalse(ZMSUtils.emitMonmetricError(-1, "unittest"));
        assertFalse(ZMSUtils.emitMonmetricError(400, null));
        assertFalse(ZMSUtils.emitMonmetricError(400, ""));
        ZMSImpl.metric = null;
        assertFalse(ZMSUtils.emitMonmetricError(400, "unittest"));
        ZMSImpl.metric = savedMetric;
    }

    @Test
    public void testMetaValueChanged() {
        assertTrue(ZMSUtils.metaValueChanged("account-1", "account-2"));
        assertFalse(ZMSUtils.metaValueChanged("account-1", "account-1"));

        assertTrue(ZMSUtils.metaValueChanged(null, "account-1"));
        assertFalse(ZMSUtils.metaValueChanged(null, null));
        assertFalse(ZMSUtils.metaValueChanged("account-1", null));

        assertTrue(ZMSUtils.metaValueChanged(10, 15));
        assertFalse(ZMSUtils.metaValueChanged(10, 10));

        assertTrue(ZMSUtils.metaValueChanged(null, 10));
        assertFalse(ZMSUtils.metaValueChanged(10, null));
    }

    @Test
    public void testConfiguredExpiryMillis() {

        assertEquals(ZMSUtils.configuredDueDateMillis(0, null, null), 0);
        assertEquals(ZMSUtils.configuredDueDateMillis(0, null, -3), 0);
        assertEquals(ZMSUtils.configuredDueDateMillis(0, null, 0), 0);
        assertEquals(ZMSUtils.configuredDueDateMillis(0, -3, null), 0);
        assertEquals(ZMSUtils.configuredDueDateMillis(0, 0, null), 0);
        assertEquals(ZMSUtils.configuredDueDateMillis(0, -3, -3), 0);
        assertEquals(ZMSUtils.configuredDueDateMillis(0, 0, 0), 0);

        long extMillis = TimeUnit.MILLISECONDS.convert(10, TimeUnit.DAYS);
        long millis = ZMSUtils.configuredDueDateMillis(0, null, 10);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(0, null, 10);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(0, -1, 10);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(0, 0, 10);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(0, 5, 10);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(0, 20, 10);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));

        millis = ZMSUtils.configuredDueDateMillis(0, 10, null);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(0, 10, -1);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(0, 10, 0);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));

        millis = ZMSUtils.configuredDueDateMillis(10, 0, 0);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(20, 10, 0);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(10, 100, 0);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(10, 100, 20);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(20, 0, 10);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(10, 0, 100);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
        millis = ZMSUtils.configuredDueDateMillis(10, 20, 100);
        assertTrue(ZMSTestUtils.validateDueDate(millis, extMillis));
    }

    @Test
    public void testEmptyIfNull() {
        Collection<String> l = emptyIfNull(null);
        assertEquals(l.size(), 0);

        l = emptyIfNull(Collections.emptyList());
        assertEquals(l.size(), 0);

        l = emptyIfNull(Collections.singletonList("s"));
        assertEquals(l.size(), 1);
    }

    @Test
    public void testSmallestExpiry() {

        Timestamp currentExpiry = Timestamp.fromCurrentTime();
        assertEquals(ZMSUtils.smallestExpiry(null, null), null);
        assertEquals(ZMSUtils.smallestExpiry(currentExpiry, null), currentExpiry);
        assertEquals(ZMSUtils.smallestExpiry(null, currentExpiry), currentExpiry);

        Timestamp expiry1 = Timestamp.fromMillis(System.currentTimeMillis() + 1000);
        Timestamp expiry2 = Timestamp.fromMillis(System.currentTimeMillis() - 1000);

        assertEquals(ZMSUtils.smallestExpiry(expiry1, expiry2), expiry2);
        assertEquals(ZMSUtils.smallestExpiry(expiry2, expiry1), expiry2);
    }

    @Test
    public void testEnforceUserAuthorityFilterCheck() {
        Authority mockAuthority = Mockito.mock(Authority.class);
        Mockito.when(mockAuthority.isAttributeRevocable("attr1")).thenReturn(true);
        Mockito.when(mockAuthority.isAttributeRevocable("attr2")).thenReturn(false);
        Mockito.when(mockAuthority.isAttributeRevocable("attr3")).thenReturn(true);
        Mockito.when(mockAuthority.isAttributeRevocable("attr4")).thenReturn(false);

        assertTrue(ZMSUtils.enforceUserAuthorityFilterCheck(mockAuthority, Set.of("attr1")));
        assertFalse(ZMSUtils.enforceUserAuthorityFilterCheck(mockAuthority, Set.of("attr2")));
        assertTrue(ZMSUtils.enforceUserAuthorityFilterCheck(mockAuthority, Set.of("attr3")));
        assertFalse(ZMSUtils.enforceUserAuthorityFilterCheck(mockAuthority, Set.of("attr4")));

        assertTrue(ZMSUtils.enforceUserAuthorityFilterCheck(mockAuthority, Set.of("attr1", "attr3")));
        assertTrue(ZMSUtils.enforceUserAuthorityFilterCheck(mockAuthority, Set.of("attr1", "attr2")));
        assertTrue(ZMSUtils.enforceUserAuthorityFilterCheck(mockAuthority, Set.of("attr2", "attr3")));
        assertTrue(ZMSUtils.enforceUserAuthorityFilterCheck(mockAuthority, Set.of("attr1", "attr2", "attr3")));

        assertFalse(ZMSUtils.enforceUserAuthorityFilterCheck(mockAuthority, Set.of("attr2", "attr4")));
    }

    @Test
    public void testIsAuditTemplateEnforced() {

        AuditTemplate auditTemplate = new AuditTemplate();

        // without a template configured we never enforce anything

        assertFalse(ZMSUtils.isAuditTemplateEnforced(null, false, new Domain().setAuditEnabled(true)));
        assertFalse(ZMSUtils.isAuditTemplateEnforced(null, true, new Domain().setAuditEnabled(true)
                .setFeatureFlags(ServerCommonConsts.ZMS_DOMAIN_FEATURE_ENFORCE_AUDIT_TEMPLATE)));

        // with the domain feature flag check disabled we always enforce
        // the template regardless of the domain settings

        assertTrue(ZMSUtils.isAuditTemplateEnforced(auditTemplate, false, null));
        assertTrue(ZMSUtils.isAuditTemplateEnforced(auditTemplate, false, new Domain()));
        assertTrue(ZMSUtils.isAuditTemplateEnforced(auditTemplate, false, new Domain().setAuditEnabled(true)));

        // with the domain feature flag check enabled the domain must be
        // audit enabled and have the enforce audit template bit set

        assertFalse(ZMSUtils.isAuditTemplateEnforced(auditTemplate, true, null));
        assertFalse(ZMSUtils.isAuditTemplateEnforced(auditTemplate, true, new Domain()));
        assertFalse(ZMSUtils.isAuditTemplateEnforced(auditTemplate, true, new Domain().setAuditEnabled(false)
                .setFeatureFlags(ServerCommonConsts.ZMS_DOMAIN_FEATURE_ENFORCE_AUDIT_TEMPLATE)));
        assertFalse(ZMSUtils.isAuditTemplateEnforced(auditTemplate, true, new Domain().setAuditEnabled(true)));
        assertFalse(ZMSUtils.isAuditTemplateEnforced(auditTemplate, true, new Domain().setAuditEnabled(true)
                .setFeatureFlags(ServerCommonConsts.ZMS_DOMAIN_FEATURE_ALLOW_SERVICE_UNDERSCORE)));

        assertTrue(ZMSUtils.isAuditTemplateEnforced(auditTemplate, true, new Domain().setAuditEnabled(true)
                .setFeatureFlags(ServerCommonConsts.ZMS_DOMAIN_FEATURE_ENFORCE_AUDIT_TEMPLATE)));
        assertTrue(ZMSUtils.isAuditTemplateEnforced(auditTemplate, true, new Domain().setAuditEnabled(true)
                .setFeatureFlags(ServerCommonConsts.ZMS_DOMAIN_FEATURE_ENFORCE_AUDIT_TEMPLATE |
                        ServerCommonConsts.ZMS_DOMAIN_FEATURE_ALLOW_SERVICE_UNDERSCORE)));
    }

    @Test
    public void testConflictError() {
        RuntimeException ex = ZMSUtils.conflictError("object already exists", "unittest");
        assertTrue(ex instanceof ResourceException);
        assertEquals(((ResourceException) ex).getCode(), ResourceException.CONFLICT);
        assertTrue(ex.getMessage().contains("object already exists"));
    }

    @Test
    public void testValidateObject() {

        Validator validator = new Validator(ZMSSchema.instance());

        // valid object - no exception

        ZMSUtils.validateObject(validator, "athenz", ZMSConsts.TYPE_DOMAIN_NAME, "getdomain");

        // null object

        try {
            ZMSUtils.validateObject(validator, null, ZMSConsts.TYPE_DOMAIN_NAME, "getdomain");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("getdomain: Missing or malformed DomainName"), ex.getMessage());
        }

        // invalid simple value - the message must include the value

        try {
            ZMSUtils.validateObject(validator, "unknown_domain!", ZMSConsts.TYPE_DOMAIN_NAME, "getdomain");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("getdomain: Invalid DomainName value: unknown_domain! "
                    + "error: String pattern mismatch"), ex.getMessage());
        }

        // invalid complex object - the message must not include the value

        Role role = new Role().setName("bad role name");
        try {
            ZMSUtils.validateObject(validator, role, ZMSConsts.TYPE_ROLE, "putrole");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("putrole: Invalid Role error: String pattern mismatch"),
                    ex.getMessage());
            assertFalse(ex.getMessage().contains(" value: "), ex.getMessage());
        }
    }

    @Test
    public void testValidateObjectValidatorException() {

        Validator validator = Mockito.mock(Validator.class);
        Mockito.when(validator.validate(Mockito.any(), anyString()))
                .thenThrow(new IllegalArgumentException("unexpected validator failure"));

        try {
            ZMSUtils.validateObject(validator, "athenz", ZMSConsts.TYPE_DOMAIN_NAME, "getdomain");
            fail();
        } catch (ResourceException ex) {
            assertEquals(ex.getCode(), ResourceException.BAD_REQUEST);
            assertTrue(ex.getMessage().contains("getdomain: Invalid DomainName value: athenz error: "
                    + "unexpected validator failure"), ex.getMessage());
        }
    }

    @Test
    public void testValidationErrorMessage() {
        assertEquals(ZMSUtils.validationErrorMessage("getdomain", "bad.domain!", "DomainName", "pattern mismatch"),
                "getdomain: Invalid DomainName value: bad.domain! error: pattern mismatch");
        assertEquals(ZMSUtils.validationErrorMessage("getdomain", 42, "Int32", "out of range"),
                "getdomain: Invalid Int32 value: 42 error: out of range");
        assertEquals(ZMSUtils.validationErrorMessage("getdomain", Boolean.TRUE, "Bool", "unexpected"),
                "getdomain: Invalid Bool value: true error: unexpected");
        assertEquals(ZMSUtils.validationErrorMessage("putrole", new Role(), "Role", "missing field"),
                "putrole: Invalid Role error: missing field");
    }

    @Test
    public void testSanitizeLogValue() {
        assertEquals(ZMSUtils.sanitizeLogValue("athenz.api"), "athenz.api");
        // control characters are replaced so log entries cannot be forged
        assertEquals(ZMSUtils.sanitizeLogValue("bad\r\nforged log line\tvalue\u0000"), "bad??forged log line?value?");
        // oversized values are truncated
        String longValue = "a".repeat(ZMSUtils.MAX_LOG_VALUE_LENGTH + 100);
        String sanitized = ZMSUtils.sanitizeLogValue(longValue);
        assertEquals(sanitized.length(), ZMSUtils.MAX_LOG_VALUE_LENGTH + 3);
        assertTrue(sanitized.endsWith("..."));
        assertEquals(ZMSUtils.sanitizeLogValue("a".repeat(ZMSUtils.MAX_LOG_VALUE_LENGTH)).length(),
                ZMSUtils.MAX_LOG_VALUE_LENGTH);
    }

    @Test
    public void testValidationErrorMessageSanitized() {
        assertEquals(ZMSUtils.validationErrorMessage("getdomain", "bad\ndomain", "DomainName", "pattern mismatch"),
                "getdomain: Invalid DomainName value: bad?domain error: pattern mismatch");
        String msg = ZMSUtils.validationErrorMessage("getdomain", "x".repeat(10000), "DomainName", "pattern mismatch");
        assertTrue(msg.length() < 400, msg);
        assertTrue(msg.contains("... error: pattern mismatch"), msg);
    }

    @Test
    public void testValidatePolicyAssertionAssumeRoleDeny() {

        Validator validator = new Validator(ZMSSchema.instance());

        // assume_role with deny effect is rejected regardless of case

        for (String action : new String[] { "assume_role", "ASSUME_ROLE", "Assume_Role" }) {
            Assertion assertion = new Assertion().setAction(action).setEffect(AssertionEffect.DENY)
                    .setResource("domain1:role.role1").setRole("domain2:role.role2");
            try {
                ZMSUtils.validatePolicyAssertion(validator, assertion, true, "unitTest");
                fail();
            } catch (ResourceException ex) {
                assertEquals(ex.getCode(), 400);
                assertTrue(ex.getMessage().contains("Assertion with assume_role action cannot have deny effect"));
            }
        }

        // assume_role with allow or default (null) effect is accepted

        ZMSUtils.validatePolicyAssertion(validator, new Assertion().setAction("ASSUME_ROLE")
                .setEffect(AssertionEffect.ALLOW).setResource("domain1:role.role1")
                .setRole("domain2:role.role2"), true, "unitTest");
        ZMSUtils.validatePolicyAssertion(validator, new Assertion().setAction("assume_role")
                .setResource("domain1:role.role1").setRole("domain2:role.role2"), true, "unitTest");

        // other actions with deny effect are accepted

        ZMSUtils.validatePolicyAssertion(validator, new Assertion().setAction("assume_role_extra")
                .setEffect(AssertionEffect.DENY).setResource("domain1:role.role1")
                .setRole("domain2:role.role2"), true, "unitTest");
        ZMSUtils.validatePolicyAssertion(validator, new Assertion().setAction("update")
                .setEffect(AssertionEffect.DENY).setResource("domain1:resource1")
                .setRole("domain2:role.role2"), true, "unitTest");
    }
}
