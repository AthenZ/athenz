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

import com.yahoo.athenz.common.server.util.ResourceUtils;
import org.testng.annotations.*;

import java.util.*;
import java.util.stream.Collectors;

import static org.testng.Assert.*;

/**
 * Database-backed tests for resolving resource access through trust delegation.
 * A role in the provider domain trusts the tenant domain, and the tenant domain
 * grants the role through an assume_role assertion whose resource is matched
 * against the trusting role name.
 */
public class ZMSResourceAccessTrustTest {

    private static final String PROVIDER = "rsrc-trust-provider";
    private static final String TENANT = "rsrc-trust-tenant";
    private static final String OTHER = "rsrc-trust-other";

    private final ZMSTestInitializer zmsTestInitializer = new ZMSTestInitializer();

    @BeforeClass
    public void startMemoryMySQL() {
        zmsTestInitializer.startMemoryMySQL();
    }

    @AfterClass
    public void stopMemoryMySQL() {
        zmsTestInitializer.stopMemoryMySQL();
    }

    @BeforeMethod
    public void setUp() throws Exception {
        zmsTestInitializer.setUp();
    }

    @AfterMethod
    public void shutDown() {
        zmsTestInitializer.shutDown();
    }

    private Assertion assertion(final String domainName, final String roleName, final String action,
            final String resource, AssertionEffect effect, boolean caseSensitive) {
        Assertion assertion = new Assertion()
                .setRole(ResourceUtils.roleResourceName(domainName, roleName))
                .setAction(action)
                .setResource(resource)
                .setEffect(effect);
        if (caseSensitive) {
            assertion.setCaseSensitive(true);
        }
        return assertion;
    }

    private Assertion assumeRole(final String roleName, final String resource) {
        return assertion(TENANT, roleName, "assume_role", resource, AssertionEffect.ALLOW, false);
    }

    private void putPolicy(ZMSImpl zmsImpl, RsrcCtxWrapper ctx, final String domainName,
            final String policyName, List<Assertion> assertions) {
        Policy policy = new Policy()
                .setName(ResourceUtils.policyResourceName(domainName, policyName))
                .setAssertions(assertions);
        zmsImpl.putPolicy(ctx, domainName, policyName, zmsTestInitializer.getAuditRef(),
                false, null, policy);
    }

    private void putTrustRole(ZMSImpl zmsImpl, RsrcCtxWrapper ctx, final String roleName,
            final String trustDomain) {
        Role role = zmsTestInitializer.createRoleObject(PROVIDER, roleName, trustDomain);
        zmsImpl.putRole(ctx, PROVIDER, roleName, zmsTestInitializer.getAuditRef(), false, null, role);
    }

    private Set<String> readResources(ZMSImpl zmsImpl, RsrcCtxWrapper ctx, final String principal,
            final String action) {
        ResourceAccessList accessList = zmsImpl.getResourceAccessList(ctx, principal, action, null);
        List<ResourceAccess> resources = accessList.getResources();
        assertEquals(resources.size(), 1);
        assertEquals(resources.get(0).getPrincipal(), principal);
        return resources.get(0).getAssertions().stream()
                .map(Assertion::getResource).collect(Collectors.toSet());
    }

    private static String data(final String roleName) {
        return PROVIDER + ":data-" + roleName;
    }

    @Test
    public void testGetResourceAccessListTrustDelegation() {

        ZMSImpl zmsImpl = zmsTestInitializer.getZms();
        RsrcCtxWrapper ctx = zmsTestInitializer.getMockDomRsrcCtx();
        final String auditRef = zmsTestInitializer.getAuditRef();

        for (String domainName : new String[] { TENANT, OTHER, PROVIDER }) {
            TopLevelDomain dom = zmsTestInitializer.createTopLevelDomainObject(domainName,
                    "Test Domain", "testOrg", zmsTestInitializer.getAdminUser(),
                    ctx.principal().getFullName());
            zmsImpl.postTopLevelDomain(ctx, auditRef, null, dom);
        }

        // tenant domain: user.joe is a direct member of the delegates role
        // and user.jane is a member of the role through the devs group

        Role delegates = zmsTestInitializer.createRoleObject(TENANT, "delegates", null,
                "user.joe", null);
        zmsImpl.putRole(ctx, TENANT, "delegates", auditRef, false, null, delegates);

        Group devs = zmsTestInitializer.createGroupObject(TENANT, "devs", "user.jane", null);
        zmsImpl.putGroup(ctx, TENANT, "devs", auditRef, false, null, devs);

        Role groupDelegates = zmsTestInitializer.createRoleObject(TENANT, "group-delegates", null,
                ResourceUtils.groupResourceName(TENANT, "devs"), null);
        zmsImpl.putRole(ctx, TENANT, "group-delegates", auditRef, false, null, groupDelegates);

        // provider domain: roles that trust the tenant domain, except
        // for the mismatch role which trusts a different domain

        final List<String> providerRoles = List.of("exact", "wild", "glob-one", "qxr", "a_b", "axb",
                "pct-role", "upper-case", "case-ok", "denied", "inactive", "grp-exact");
        for (String roleName : providerRoles) {
            putTrustRole(zmsImpl, ctx, roleName, TENANT);
        }
        putTrustRole(zmsImpl, ctx, "mismatch", OTHER);

        // each provider role grants read access to its own resource

        List<Assertion> readAssertions = new ArrayList<>();
        for (String roleName : providerRoles) {
            readAssertions.add(assertion(PROVIDER, roleName, "read", data(roleName),
                    AssertionEffect.ALLOW, false));
        }
        readAssertions.add(assertion(PROVIDER, "mismatch", "read", data("mismatch"),
                AssertionEffect.ALLOW, false));
        putPolicy(zmsImpl, ctx, PROVIDER, "readers", readAssertions);

        // tenant domain: assume_role assertions for the delegates role

        final String roleRsrc = PROVIDER + ":role.";
        List<Assertion> trustAssertions = new ArrayList<>();
        trustAssertions.add(assumeRole("delegates", roleRsrc + "exact"));
        trustAssertions.add(assumeRole("delegates", "*:role.wild"));
        trustAssertions.add(assumeRole("delegates", roleRsrc + "glob-*"));
        trustAssertions.add(assumeRole("delegates", roleRsrc + "q?r"));

        // literal _ must only match itself: a_b matches but axb does not

        trustAssertions.add(assumeRole("delegates", roleRsrc + "a_b"));

        // literal % must not act as a SQL wildcard and match pct-role

        trustAssertions.add(assumeRole("delegates", roleRsrc + "pct%"));

        // case-sensitive resources: Upper* must not match upper-case
        // while an exact case match is still valid

        trustAssertions.add(assertion(TENANT, "delegates", "assume_role", roleRsrc + "Upper*",
                AssertionEffect.ALLOW, true));
        trustAssertions.add(assertion(TENANT, "delegates", "assume_role", roleRsrc + "case-ok",
                AssertionEffect.ALLOW, true));

        // the mismatch role trusts another domain so this must be ignored

        trustAssertions.add(assumeRole("delegates", roleRsrc + "mismatch"));

        // deny assume_role assertions never grant access

        trustAssertions.add(assertion(TENANT, "delegates", "assume_role", roleRsrc + "denied",
                AssertionEffect.DENY, false));

        // group based membership in the assume_role assertion role

        trustAssertions.add(assumeRole("group-delegates", roleRsrc + "grp-exact"));
        putPolicy(zmsImpl, ctx, TENANT, "trust", trustAssertions);

        // the inactive role is only granted by an inactive policy version

        putPolicy(zmsImpl, ctx, TENANT, "trust-versioned",
                List.of(assumeRole("delegates", roleRsrc + "unused")));
        zmsImpl.putPolicyVersion(ctx, TENANT, "trust-versioned",
                new PolicyOptions().setVersion("1").setFromVersion("0"), auditRef, false, null);
        zmsImpl.putAssertionPolicyVersion(ctx, TENANT, "trust-versioned", "1", auditRef, null,
                assumeRole("delegates", roleRsrc + "inactive"));

        // user.joe gets access only through the valid delegations

        Set<String> joeResources = readResources(zmsImpl, ctx, "user.joe", "read");
        assertEquals(joeResources, Set.of(data("exact"), data("wild"), data("glob-one"),
                data("qxr"), data("a_b"), data("case-ok")));

        // user.jane gets access only through the group based delegation

        Set<String> janeResources = readResources(zmsImpl, ctx, "user.jane", "read");
        assertEquals(janeResources, Set.of(data("grp-exact")));

        // without an action, user.joe gets the same provider read assertions
        // and the tenant assertions except assume_role ones

        Set<String> joeAllResources = readResources(zmsImpl, ctx, "user.joe", null);
        assertEquals(joeAllResources, joeResources);

        // once the inactive version is activated, the inactive role is included

        zmsImpl.setActivePolicyVersion(ctx, TENANT, "trust-versioned",
                new PolicyOptions().setVersion("1"), auditRef, null);
        joeResources = readResources(zmsImpl, ctx, "user.joe", "read");
        assertTrue(joeResources.contains(data("inactive")));

        // removing user.joe from the delegates role removes all delegated access

        zmsImpl.deleteMembership(ctx, TENANT, "delegates", "user.joe", auditRef, null);
        assertTrue(readResources(zmsImpl, ctx, "user.joe", "read").isEmpty());

        for (String domainName : new String[] { PROVIDER, OTHER, TENANT }) {
            zmsImpl.deleteTopLevelDomain(ctx, domainName, auditRef, null);
        }
    }
}
