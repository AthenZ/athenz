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

import com.yahoo.athenz.common.server.store.ObjectStoreConnection;
import com.yahoo.athenz.common.server.util.ResourceUtils;
import com.yahoo.rdl.Timestamp;
import org.testng.annotations.*;

import java.util.*;
import java.util.concurrent.TimeUnit;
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

    @DataProvider(name = "ineligibleGroupHops")
    public static Object[][] ineligibleGroupHops() {
        return new Object[][] {
                { "principal-in-group", "pending" },
                { "principal-in-group", "expired" },
                { "principal-in-group", "disabled" },
                { "group-in-role", "pending" },
                { "group-in-role", "expired" },
                { "group-in-role", "disabled" },
        };
    }

    @Test(dataProvider = "ineligibleGroupHops")
    public void testGetResourceAccessListIneligibleGroupHop(final String hop, final String state)
            throws Exception {

        ZMSImpl zmsImpl = zmsTestInitializer.getZms();
        RsrcCtxWrapper ctx = zmsTestInitializer.getMockDomRsrcCtx();
        final String auditRef = zmsTestInitializer.getAuditRef();
        final String admin = zmsTestInitializer.getAdminUser();

        final String suffix = hop.substring(0, hop.indexOf('-')) + "-" + state;
        final String tenant = "rsrc-hop-tenant-" + suffix;
        final String provider = "rsrc-hop-provider-" + suffix;
        final String groupName = ResourceUtils.groupResourceName(tenant, "devs");

        // use a principal unique to this case so a failure in one case does not
        // leak access into the other cases

        final String member = "user.jane-" + suffix;

        for (String domainName : new String[] { tenant, provider }) {
            TopLevelDomain dom = zmsTestInitializer.createTopLevelDomainObject(domainName,
                    "Test Domain", "testOrg", admin, ctx.principal().getFullName());
            zmsImpl.postTopLevelDomain(ctx, auditRef, null, dom);
        }

        try {
            // tenant domain: the member is in the devs group, the group is in the
            // group-delegates role, and that role has a direct read assertion and
            // an assume_role assertion for the provider role

            Group devs = zmsTestInitializer.createGroupObject(tenant, "devs", member, null);
            zmsImpl.putGroup(ctx, tenant, "devs", auditRef, false, null, devs);

            Role groupDelegates = zmsTestInitializer.createRoleObject(tenant, "group-delegates", null,
                    groupName, null);
            zmsImpl.putRole(ctx, tenant, "group-delegates", auditRef, false, null, groupDelegates);

            final String directRsrc = tenant + ":data-direct";
            final String delegatedRsrc = provider + ":data-delegated";
            putPolicy(zmsImpl, ctx, tenant, "group-policy", List.of(
                    assertion(tenant, "group-delegates", "read", directRsrc, AssertionEffect.ALLOW, false),
                    assertion(tenant, "group-delegates", "assume_role", provider + ":role.delegated",
                            AssertionEffect.ALLOW, false)));

            // provider domain: a role that trusts the tenant domain

            Role delegated = zmsTestInitializer.createRoleObject(provider, "delegated", tenant);
            zmsImpl.putRole(ctx, provider, "delegated", auditRef, false, null, delegated);
            putPolicy(zmsImpl, ctx, provider, "delegated-policy", List.of(
                    assertion(provider, "delegated", "read", delegatedRsrc, AssertionEffect.ALLOW, false)));

            // with eligible memberships on both hops, both assertions are returned

            assertEquals(readResources(zmsImpl, ctx, member, "read"), Set.of(directRsrc, delegatedRsrc));

            // now make only the requested hop ineligible directly in the store

            final Timestamp pastExpiry = Timestamp.fromMillis(System.currentTimeMillis()
                    - TimeUnit.DAYS.toMillis(1));
            try (ObjectStoreConnection con = zmsImpl.dbService.store.getConnection(true, true)) {
                if (hop.equals("principal-in-group")) {
                    switch (state) {
                        case "pending":
                            con.deleteGroupMember(tenant, "devs", member, admin, auditRef);
                            con.insertGroupMember(tenant, "devs", new GroupMember().setMemberName(member)
                                    .setApproved(false).setPendingState("ADD"), admin, auditRef);
                            break;
                        case "expired":
                            con.deleteGroupMember(tenant, "devs", member, admin, auditRef);
                            con.insertGroupMember(tenant, "devs", new GroupMember().setMemberName(member)
                                    .setExpiration(pastExpiry), admin, auditRef);
                            break;
                        default:
                            con.updateGroupMemberDisabledState(tenant, "devs", member, admin, 1, auditRef);
                            break;
                    }
                } else {
                    switch (state) {
                        case "pending":
                            con.deleteRoleMember(tenant, "group-delegates", groupName, admin, auditRef);
                            con.insertRoleMember(tenant, "group-delegates", new RoleMember().setMemberName(groupName)
                                    .setApproved(false).setPendingState("ADD"), admin, auditRef);
                            break;
                        case "expired":
                            con.deleteRoleMember(tenant, "group-delegates", groupName, admin, auditRef);
                            con.insertRoleMember(tenant, "group-delegates", new RoleMember().setMemberName(groupName)
                                    .setExpiration(pastExpiry), admin, auditRef);
                            break;
                        default:
                            con.updateRoleMemberDisabledState(tenant, "group-delegates", groupName, admin, 1,
                                    auditRef);
                            break;
                    }
                }
            }

            // neither the direct nor the delegated assertion must be returned through the group

            assertTrue(readResources(zmsImpl, ctx, member, "read").isEmpty(),
                    hop + " membership in state " + state + " must not grant access");
            assertTrue(readResources(zmsImpl, ctx, member, null).isEmpty(),
                    hop + " membership in state " + state + " must not grant access without action");
        } finally {
            for (String domainName : new String[] { provider, tenant }) {
                zmsImpl.deleteTopLevelDomain(ctx, domainName, auditRef, null);
            }
        }
    }
}
