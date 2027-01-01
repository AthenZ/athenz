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
package com.yahoo.athenz.crypki.ssh;

import com.yahoo.athenz.auth.Authorizer;
import com.yahoo.athenz.auth.Principal;
import com.yahoo.athenz.common.server.ServerResourceException;
import com.yahoo.athenz.common.server.ssh.SSHCertRecord;
import com.yahoo.athenz.zts.SSHCertRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Requires the {@code ssh_request} action on
 * <ul>
 * <li>{@code <user authz domain>:aws.ssh_user.<ssh principal>} for each user
 * requested. User names are global to all hosts that trust the CA, so the
 * domain is not the one of the principal, whose administrators could grant
 * themselves any user. It is set by {@code athenz.crypki.ssh.user_authz_domain}
 * and all user requests are denied without it.</li>
 * <li>{@code <principal domain>:aws.ssh_host.<service>} for the certificate of
 * a host that runs the service. The host must have a record, and all of the
 * requested principals must be the principals or the private IP address in
 * it.</li>
 * </ul>
 * The {@code aws.} prefix is set by {@code athenz.crypki.ssh.authz_resource_prefix}.
 */
public class DefaultSSHRequestAuthorizer implements SSHRequestAuthorizer {

    private static final Logger LOGGER = LoggerFactory.getLogger(DefaultSSHRequestAuthorizer.class);

    static final String ACTION = "ssh_request";

    private final String resourcePrefix = System.getProperty(SSHConsts.PROP_AUTHZ_RESOURCE_PREFIX,
            SSHConsts.DEFAULT_AUTHZ_RESOURCE_PREFIX);
    private final String userAuthzDomain = System.getProperty(SSHConsts.PROP_USER_AUTHZ_DOMAIN, "").strip();

    @Override
    public SSHCertRequest authorizeUser(Authorizer authorizer, Principal principal, SSHCertRequest request)
            throws ServerResourceException {
        if (userAuthzDomain.isEmpty()) {
            throw forbidden(principal, SSHConsts.PROP_USER_AUTHZ_DOMAIN + " is not configured");
        }
        for (String sshPrincipal : request.getCertRequestData().getPrincipals()) {
            checkAccess(authorizer, principal, userAuthzDomain + ":" + resourcePrefix + "ssh_user." + sshPrincipal);
        }
        return request;
    }

    @Override
    public SSHCertRequest authorizeHost(Authorizer authorizer, Principal principal, SSHCertRequest request,
            SSHCertRecord record) throws ServerResourceException {

        if (record == null || record.getService() == null) {
            throw forbidden(principal, "no SSH certificate record for the host");
        }

        Set<String> recordPrincipals = new HashSet<>();
        if (record.getPrincipals() != null) {
            recordPrincipals.addAll(Arrays.asList(record.getPrincipals().split(",")));
        }

        // the instance id only counts if it is one of the certificate principals

        recordPrincipals.add(record.getPrivateIP());
        if (!recordPrincipals.containsAll(request.getCertRequestData().getPrincipals())) {
            throw forbidden(principal, "SSH principal not valid for service " + record.getService());
        }

        final int idx = record.getService().lastIndexOf('.');
        if (idx < 0 || !record.getService().substring(0, idx).equals(principal.getDomain())) {
            throw forbidden(principal, "service " + record.getService() + " is in another domain");
        }
        checkAccess(authorizer, principal, principal.getDomain() + ":" + resourcePrefix + "ssh_host."
                + record.getService().substring(idx + 1));
        return request;
    }

    private static void checkAccess(Authorizer authorizer, Principal principal, String resource)
            throws ServerResourceException {
        if (!authorizer.access(ACTION, resource, principal, null)) {
            throw forbidden(principal, "no " + ACTION + " access to " + resource);
        }
    }

    private static ServerResourceException forbidden(Principal principal, String reason) {
        LOGGER.error("SSH certificate request from {} denied: {}", principal.getFullName(), reason);
        return new ServerResourceException(ServerResourceException.FORBIDDEN,
                "SSH certificate request not authorized: " + reason);
    }
}
