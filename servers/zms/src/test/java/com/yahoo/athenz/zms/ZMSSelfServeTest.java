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

import com.yahoo.athenz.auth.Authority;
import com.yahoo.athenz.auth.Principal;
import com.yahoo.athenz.auth.impl.SimplePrincipal;
import org.mockito.MockitoAnnotations;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import java.util.ArrayList;
import java.util.List;

import static org.testng.Assert.*;

public class ZMSSelfServeTest {

    // unique marker embedded in the objects created by this test so that our
    // cross-domain search assertions are not affected by data created elsewhere

    private static final String MARKER = "zmsselfservemarker";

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
        MockitoAnnotations.openMocks(this);
        zmsTestInitializer.setUp();
    }

    private Principal getPrincipal(final String domainName, final String userName) {
        Authority principalAuthority = new com.yahoo.athenz.common.server.debug.DebugPrincipalAuthority();
        final String unsignedCreds = "v=U1;d=" + domainName + ";n=" + userName;
        return SimplePrincipal.create(domainName, userName, unsignedCreds + ";s=signature", 0, principalAuthority);
    }

    private void createDomain(final String domainName) {
        ZMSImpl zmsImpl = zmsTestInitializer.getZms();
        RsrcCtxWrapper ctx = zmsTestInitializer.getMockDomRsrcCtx();
        final String auditRef = zmsTestInitializer.getAuditRef();

        TopLevelDomain dom = zmsTestInitializer.createTopLevelDomainObject(domainName,
                "Test " + domainName, "testOrg", zmsTestInitializer.getAdminUser());
        zmsImpl.postTopLevelDomain(ctx, auditRef, null, dom);
    }

    private boolean containsObject(SelfServeObjects objects, final String domainName, final String name) {
        for (SelfServeObject object : objects.getList()) {
            if (object.getDomainName().equals(domainName) && object.getName().equals(name)) {
                return true;
            }
        }
        return false;
    }

    private SelfServeObject findObject(SelfServeObjects objects, final String domainName, final String name) {
        for (SelfServeObject object : objects.getList()) {
            if (object.getDomainName().equals(domainName) && object.getName().equals(name)) {
                return object;
            }
        }
        return null;
    }

    @Test
    public void testGetSelfServeRoles() {

        final String domainName = "self-serve-role-dom";

        ZMSImpl zmsImpl = zmsTestInitializer.getZms();
        RsrcCtxWrapper ctx = zmsTestInitializer.getMockDomRsrcCtx();
        final String auditRef = zmsTestInitializer.getAuditRef();

        createDomain(domainName);

        Principal principal = getPrincipal("user", "john");
        ResourceContext rsrcCtx = zmsTestInitializer.createResourceContext(principal);

        // a self-service role whose description contains the marker (with a couple
        // of members; review is left disabled so they remain active)

        List<RoleMember> roleMembers = new ArrayList<>();
        roleMembers.add(new RoleMember().setMemberName("user.test1"));
        roleMembers.add(new RoleMember().setMemberName("user.test2"));
        Role descRole = zmsTestInitializer.createRoleObject(domainName, "sredb-readers", null, roleMembers);
        descRole.setSelfServe(true);
        descRole.setDescription("grants " + MARKER + " read access");
        descRole.setSelfRenew(true);
        descRole.setSelfRenewMins(4320);
        descRole.setMemberExpiryDays(90);
        zmsImpl.putRole(ctx, domainName, "sredb-readers", auditRef, false, null, descRole);

        // a self-service, review-enabled role whose name contains the marker (no members)

        Role nameRole = zmsTestInitializer.createRoleObject(domainName, MARKER + "-role", null, null);
        nameRole.setSelfServe(true);
        nameRole.setReviewEnabled(true);
        nameRole.setDescription("plain description");
        zmsImpl.putRole(ctx, domainName, MARKER + "-role", auditRef, false, null, nameRole);

        // a role that is NOT self-service but whose description contains the marker;
        // it must never be returned by the self-service search

        Role nonSelfServeRole = zmsTestInitializer.createRoleObject(domainName, "restricted", null, null);
        nonSelfServeRole.setDescription("internal " + MARKER + " only");
        zmsImpl.putRole(ctx, domainName, "restricted", auditRef, false, null, nonSelfServeRole);

        SelfServeObjects selfServeObjects = zmsImpl.getSelfServeRoles(rsrcCtx, MARKER, false);
        assertNotNull(selfServeObjects);
        assertNotNull(selfServeObjects.getList());

        // both self-service roles (name and description match) are returned; the
        // non self-service role is excluded even though its description matches

        assertTrue(containsObject(selfServeObjects, domainName, "sredb-readers"));
        assertTrue(containsObject(selfServeObjects, domainName, MARKER + "-role"));
        assertFalse(containsObject(selfServeObjects, domainName, "restricted"));

        // verify the returned metadata is populated

        SelfServeObject descObject = findObject(selfServeObjects, domainName, "sredb-readers");
        assertNotNull(descObject);
        assertEquals(descObject.getDescription(), "grants " + MARKER + " read access");
        assertEquals(descObject.getSelfRenew(), Boolean.TRUE);
        assertEquals(descObject.getSelfRenewMins(), Integer.valueOf(4320));
        assertEquals(descObject.getMemberExpiryDays(), Integer.valueOf(90));
        assertNotNull(descObject.getDomainMemberExpiryDays());
        assertEquals(descObject.getReviewEnabled(), Boolean.FALSE);

        // the review-enabled role reports review enabled

        SelfServeObject nameObject = findObject(selfServeObjects, domainName, MARKER + "-role");
        assertNotNull(nameObject);
        assertEquals(nameObject.getReviewEnabled(), Boolean.TRUE);

        // the match is case-insensitive

        SelfServeObjects mixedCase = zmsImpl.getSelfServeRoles(rsrcCtx, "  ZmsSelfServeMarker  ", false);
        assertTrue(containsObject(mixedCase, domainName, "sredb-readers"));
        assertTrue(containsObject(mixedCase, domainName, MARKER + "-role"));

        // a substring with no matches returns an empty list

        SelfServeObjects noMatch = zmsImpl.getSelfServeRoles(rsrcCtx, "no-such-substring-value", false);
        assertNotNull(noMatch);
        assertTrue(noMatch.getList().isEmpty());

        // an empty/null substring returns all self-service roles (still excluding
        // the non self-service role)

        SelfServeObjects allRoles = zmsImpl.getSelfServeRoles(rsrcCtx, null, false);
        assertTrue(containsObject(allRoles, domainName, "sredb-readers"));
        assertTrue(containsObject(allRoles, domainName, MARKER + "-role"));
        assertFalse(containsObject(allRoles, domainName, "restricted"));

        zmsImpl.deleteTopLevelDomain(ctx, domainName, auditRef, null);
    }

    @Test
    public void testGetSelfServeGroups() {

        final String domainName = "self-serve-group-dom";

        ZMSImpl zmsImpl = zmsTestInitializer.getZms();
        RsrcCtxWrapper ctx = zmsTestInitializer.getMockDomRsrcCtx();
        final String auditRef = zmsTestInitializer.getAuditRef();

        createDomain(domainName);

        Principal principal = getPrincipal("user", "john");
        ResourceContext rsrcCtx = zmsTestInitializer.createResourceContext(principal);

        // a self-service group whose name contains the marker (with a couple of
        // members; review left disabled so they remain active)

        List<GroupMember> groupMembers = new ArrayList<>();
        groupMembers.add(new GroupMember().setMemberName("user.test1"));
        groupMembers.add(new GroupMember().setMemberName("user.test2"));
        Group selfServeGroup = zmsTestInitializer.createGroupObject(domainName, MARKER + "-team", groupMembers);
        selfServeGroup.setSelfServe(true);
        selfServeGroup.setSelfRenew(true);
        selfServeGroup.setSelfRenewMins(1440);
        selfServeGroup.setMemberExpiryDays(60);
        selfServeGroup.setDescription("team for " + MARKER + "-descmatch only");
        zmsImpl.putGroup(ctx, domainName, MARKER + "-team", auditRef, false, null, selfServeGroup);

        // a group that is NOT self-service - it must never be returned

        Group nonSelfServeGroup = zmsTestInitializer.createGroupObject(domainName, MARKER + "-private", null);
        zmsImpl.putGroup(ctx, domainName, MARKER + "-private", auditRef, false, null, nonSelfServeGroup);

        SelfServeObjects selfServeObjects = zmsImpl.getSelfServeGroups(rsrcCtx, MARKER.toUpperCase(), false);
        assertNotNull(selfServeObjects);
        assertNotNull(selfServeObjects.getList());

        assertTrue(containsObject(selfServeObjects, domainName, MARKER + "-team"));
        assertFalse(containsObject(selfServeObjects, domainName, MARKER + "-private"));

        SelfServeObject groupObject = findObject(selfServeObjects, domainName, MARKER + "-team");
        assertNotNull(groupObject);
        assertEquals(groupObject.getDescription(), "team for " + MARKER + "-descmatch only");
        assertEquals(groupObject.getSelfRenew(), Boolean.TRUE);
        assertEquals(groupObject.getSelfRenewMins(), Integer.valueOf(1440));
        assertEquals(groupObject.getMemberExpiryDays(), Integer.valueOf(60));
        assertNotNull(groupObject.getDomainMemberExpiryDays());
        assertEquals(groupObject.getReviewEnabled(), Boolean.FALSE);

        // a substring that only appears in the description also matches

        SelfServeObjects descMatch = zmsImpl.getSelfServeGroups(rsrcCtx, "DESCMATCH", false);
        assertTrue(containsObject(descMatch, domainName, MARKER + "-team"));
        assertFalse(containsObject(descMatch, domainName, MARKER + "-private"));

        // a substring with no matches returns an empty list

        SelfServeObjects noMatch = zmsImpl.getSelfServeGroups(rsrcCtx, "no-such-substring-value", false);
        assertNotNull(noMatch);
        assertTrue(noMatch.getList().isEmpty());

        // an empty/null substring returns all self-service groups

        SelfServeObjects allGroups = zmsImpl.getSelfServeGroups(rsrcCtx, "", false);
        assertTrue(containsObject(allGroups, domainName, MARKER + "-team"));
        assertFalse(containsObject(allGroups, domainName, MARKER + "-private"));

        zmsImpl.deleteTopLevelDomain(ctx, domainName, auditRef, null);
    }

    @Test
    public void testGetSelfServeMembershipOverlay() {

        final String domainName = "self-serve-overlay-dom";

        ZMSImpl zmsImpl = zmsTestInitializer.getZms();
        RsrcCtxWrapper ctx = zmsTestInitializer.getMockDomRsrcCtx();
        final String auditRef = zmsTestInitializer.getAuditRef();

        createDomain(domainName);

        // the overlay is computed for the calling principal - user.john

        Principal principal = getPrincipal("user", "john");
        ResourceContext rsrcCtx = zmsTestInitializer.createResourceContext(principal);

        // a self-service role where john is a direct, active member with an expiration

        com.yahoo.rdl.Timestamp expiry = com.yahoo.rdl.Timestamp.fromMillis(
                System.currentTimeMillis() + 30L * 24 * 60 * 60 * 1000);
        List<RoleMember> directMembers = new ArrayList<>();
        directMembers.add(new RoleMember().setMemberName("user.john").setExpiration(expiry));
        Role directRole = zmsTestInitializer.createRoleObject(domainName, MARKER + "-direct", null, directMembers);
        directRole.setSelfServe(true);
        zmsImpl.putRole(ctx, domainName, MARKER + "-direct", auditRef, false, null, directRole);

        // a self-service role john has no relationship with

        Role otherRole = zmsTestInitializer.createRoleObject(domainName, MARKER + "-other", null, null);
        otherRole.setSelfServe(true);
        zmsImpl.putRole(ctx, domainName, MARKER + "-other", auditRef, false, null, otherRole);

        // a group john belongs to, added as a member of a self-service role so that
        // john inherits that role through the group

        List<GroupMember> groupMembers = new ArrayList<>();
        groupMembers.add(new GroupMember().setMemberName("user.john"));
        Group engGroup = zmsTestInitializer.createGroupObject(domainName, MARKER + "-enggroup", groupMembers);
        zmsImpl.putGroup(ctx, domainName, MARKER + "-enggroup", auditRef, false, null, engGroup);

        final String groupPrincipal = domainName + ":group." + MARKER + "-enggroup";
        List<RoleMember> inheritedMembers = new ArrayList<>();
        inheritedMembers.add(new RoleMember().setMemberName(groupPrincipal));
        Role inheritedRole = zmsTestInitializer.createRoleObject(domainName, MARKER + "-inherited", null, inheritedMembers);
        inheritedRole.setSelfServe(true);
        zmsImpl.putRole(ctx, domainName, MARKER + "-inherited", auditRef, false, null, inheritedRole);

        // a self-service group john is a direct member of, and one he is not

        List<GroupMember> myGroupMembers = new ArrayList<>();
        myGroupMembers.add(new GroupMember().setMemberName("user.john").setExpiration(expiry));
        Group myGroup = zmsTestInitializer.createGroupObject(domainName, MARKER + "-mygroup", myGroupMembers);
        myGroup.setSelfServe(true);
        zmsImpl.putGroup(ctx, domainName, MARKER + "-mygroup", auditRef, false, null, myGroup);

        Group otherGroup = zmsTestInitializer.createGroupObject(domainName, MARKER + "-othergroup", null);
        otherGroup.setSelfServe(true);
        zmsImpl.putGroup(ctx, domainName, MARKER + "-othergroup", auditRef, false, null, otherGroup);

        // the discovery list (memberOnly=false) returns every self-service role
        // and does not compute the per-principal overlay

        SelfServeObjects roles = zmsImpl.getSelfServeRoles(rsrcCtx, MARKER, false);
        for (final String roleName : new String[] { "-direct", "-other", "-inherited" }) {
            SelfServeObject object = findObject(roles, domainName, MARKER + roleName);
            assertNotNull(object, roleName);
            assertEquals(object.getMemberStatus(), "none");
            assertNull(object.getExpiration());
            assertNull(object.getInheritedFrom());
        }

        // memberOnly returns only the roles john is related to, with the
        // per-principal overlay populated, and excludes the unrelated role

        SelfServeObjects mine = zmsImpl.getSelfServeRoles(rsrcCtx, MARKER, true);
        assertFalse(containsObject(mine, domainName, MARKER + "-other"));

        SelfServeObject direct = findObject(mine, domainName, MARKER + "-direct");
        assertNotNull(direct);
        assertEquals(direct.getMemberStatus(), "member");
        assertNotNull(direct.getExpiration());
        assertNull(direct.getInheritedFrom());

        SelfServeObject inherited = findObject(mine, domainName, MARKER + "-inherited");
        assertNotNull(inherited);
        assertEquals(inherited.getMemberStatus(), "member");
        assertEquals(inherited.getInheritedFrom(), groupPrincipal);

        // same behavior for groups: discovery list has no overlay

        SelfServeObjects groups = zmsImpl.getSelfServeGroups(rsrcCtx, MARKER, false);
        for (final String groupName : new String[] { "-mygroup", "-othergroup" }) {
            SelfServeObject object = findObject(groups, domainName, MARKER + groupName);
            assertNotNull(object, groupName);
            assertEquals(object.getMemberStatus(), "none");
            assertNull(object.getExpiration());
        }

        // memberOnly returns only the group john is a member of, with the overlay

        SelfServeObjects myGroups = zmsImpl.getSelfServeGroups(rsrcCtx, MARKER, true);
        assertFalse(containsObject(myGroups, domainName, MARKER + "-othergroup"));

        SelfServeObject member = findObject(myGroups, domainName, MARKER + "-mygroup");
        assertNotNull(member);
        assertEquals(member.getMemberStatus(), "member");
        assertNotNull(member.getExpiration());
        assertNull(member.getInheritedFrom());

        zmsImpl.deleteTopLevelDomain(ctx, domainName, auditRef, null);
    }

    @Test
    public void testNormalizeSelfServeMatchString() {
        assertNull(ZMSImpl.normalizeSelfServeMatchString(null));
        assertEquals(ZMSImpl.normalizeSelfServeMatchString("  MixedCase  "), "mixedcase");
        assertEquals(ZMSImpl.normalizeSelfServeMatchString(""), "");
    }
}
