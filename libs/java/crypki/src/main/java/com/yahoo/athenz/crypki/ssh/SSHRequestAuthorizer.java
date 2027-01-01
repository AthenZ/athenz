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

/**
 * Decides if a principal may get the requested SSH certificate. Deployments
 * with their own rules configure an implementation with a public no-argument
 * constructor in {@code athenz.crypki.ssh.request_authorizer_class}.
 */
public interface SSHRequestAuthorizer {

    /**
     * @param authorizer server authorizer for policy checks
     * @param principal authenticated principal, never null
     * @param request user certificate request
     * @return the request to sign: either the given one or a copy with changed
     *         principals, sources or command
     * @throws ServerResourceException if the request is not authorized
     */
    SSHCertRequest authorizeUser(Authorizer authorizer, Principal principal, SSHCertRequest request)
            throws ServerResourceException;

    /**
     * Not called for the host certificates issued as part of an instance
     * register or refresh: the server has already validated those.
     *
     * @param authorizer server authorizer for policy checks
     * @param principal authenticated principal, never null
     * @param request host certificate request
     * @param record record of the host's certificate, null if there is none
     * @return the request to sign: either the given one or a changed copy
     * @throws ServerResourceException if the request is not authorized
     */
    SSHCertRequest authorizeHost(Authorizer authorizer, Principal principal, SSHCertRequest request,
            SSHCertRecord record) throws ServerResourceException;
}
