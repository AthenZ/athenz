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
package com.yahoo.athenz.common.server.ssh;

import com.yahoo.athenz.auth.Principal;
import com.yahoo.athenz.auth.Authorizer;
import com.yahoo.athenz.common.server.ServerResourceException;
import com.yahoo.athenz.zts.SSHCertRequest;
import com.yahoo.athenz.zts.SSHCertificates;

public interface SSHSigner {

    /**
     * Generate an SSH Certificate based on the given request
     * for a given principal
     * @param principal Principal requesting the ssh certificates
     * @param certRequest SSH Certificate Request
     * @param certRecord SSH Host Certificate Record if server had one
     * @param certType requested certificate type: user or host or null. If null,
     *                 no verification is necessary otherwise the implementation
     *                 must verify that the certRequest matches the requested type.
     * @param signerKeyId requested signer key id if configured for the domain
     * @return SSH Certificates. Any error conditions are handled
     * by throwing com.yahoo.athenz.common.rest.ResourceExceptions
     */
    default SSHCertificates generateCertificate(Principal principal, SSHCertRequest certRequest,
            SSHCertRecord certRecord, String certType, String signerKeyId) throws ServerResourceException {
        return null;
    }

    /**
     * Retrieve the SSH Signer certificate for the given type
     * @param certType signer type: user or host
     * @param signerKeyId requested signer key id if configured for the domain
     * @return SSH Signer Certificate. Any error conditions are handled
     * by throwing com.yahoo.athenz.common.rest.ResourceExceptions
     */
    default String getSignerCertificate(String certType, String signerKeyId) throws ServerResourceException {
        return null;
    }

    /**
     * Set the server authorizer object that the ssh signer
     * can use to for any authorization checks, if necessary
     * @param authorizer Authorizer object
     */
    default void setAuthorizer(Authorizer authorizer) {
    }

    /**
     * Close the sshSigner signer object and release all
     * allocated resources (if any)
     */
    default void close() {
    }

    /**
     * Signers that do not support the legacy free-form csr return true here.
     * The server then converts a csr into certificate request data and meta
     * fields, and does not set the csr field in the request. It also sets the
     * origin of all requests to the client IP address that it has seen.
     * @return true if the csr must be converted, false to get the csr as is
     */
    default boolean isCertRequestDataRequired() {
        return false;
    }
}
