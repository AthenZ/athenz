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
import com.yahoo.athenz.common.server.ssh.SSHSigner;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.zts.SSHCertRequest;
import com.yahoo.athenz.zts.SSHCertRequestData;
import com.yahoo.athenz.zts.SSHCertRequestMeta;
import com.yahoo.athenz.zts.SSHCertificate;
import com.yahoo.athenz.zts.SSHCertificates;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * In-process {@link SSHSigner}: mints OpenSSH host and user certificates and
 * has a KMS or HSM key sign them through an {@link SSHKeyClient}.
 *
 * <p>Only requests with certificate request data are supported. The server
 * converts the legacy free-form csr, see {@link #isCertRequestDataRequired()}.
 */
public class CrypkiSSHSigner implements SSHSigner {

    private static final Logger LOGGER = LoggerFactory.getLogger(CrypkiSSHSigner.class);

    private static final Pattern PRINCIPAL = Pattern.compile("[\\x21-\\x7e&&[^,]]+");
    private static final Pattern WILDCARD = Pattern.compile("[*?!]");

    private final SSHKeyMap keyMap;
    private final SSHRequestAuthorizer requestAuthorizer;
    private final int userValiditySecs;
    private final int hostValiditySecs;
    private final String hostKeyIdSuffix;
    private final SSHCertificateMinter minter = new SSHCertificateMinter();
    private final SSHKeyIds keyIds = new SSHKeyIds();
    private final Map<String, SSHCaKey> caKeys = new HashMap<>();
    private Authorizer authorizer;

    public CrypkiSSHSigner(SSHKeyClient keyClient, SSHKeyMap keyMap) {
        this(keyClient, keyMap, loadRequestAuthorizer());
    }

    public CrypkiSSHSigner(SSHKeyClient keyClient, SSHKeyMap keyMap, SSHRequestAuthorizer requestAuthorizer) {
        this.keyMap = keyMap;
        this.requestAuthorizer = requestAuthorizer;
        this.userValiditySecs = validitySecs(SSHConsts.PROP_USER_CERT_EXPIRY_MINS,
                SSHConsts.DEFAULT_USER_CERT_EXPIRY_MINS);
        this.hostValiditySecs = validitySecs(SSHConsts.PROP_HOST_CERT_EXPIRY_MINS,
                SSHConsts.DEFAULT_HOST_CERT_EXPIRY_MINS);
        this.hostKeyIdSuffix = System.getProperty(SSHConsts.PROP_HOST_KEY_ID_SUFFIX, "");

        // a missing or unsupported key must fail the startup and not the first request

        keyMap.getKeyIds().forEach(id -> caKeys.put(id, SSHCaKey.load(keyClient, id)));
    }

    private static SSHRequestAuthorizer loadRequestAuthorizer() {
        final String className = System.getProperty(SSHConsts.PROP_REQUEST_AUTHORIZER_CLASS,
                DefaultSSHRequestAuthorizer.class.getName());
        try {
            return (SSHRequestAuthorizer) Class.forName(className).getDeclaredConstructor().newInstance();
        } catch (Exception ex) {
            throw new CrypkiException("Invalid SSH request authorizer class: " + className, ex);
        }
    }

    private static int validitySecs(String property, int defaultMins) {
        final String value = System.getProperty(property, String.valueOf(defaultMins));
        try {
            final int secs = Math.toIntExact(TimeUnit.MINUTES.toSeconds(Integer.parseInt(value)));
            if (secs > 0) {
                return secs;
            }
        } catch (NumberFormatException | ArithmeticException ex) {
            LOGGER.error("Unable to parse {}", property, ex);
        }
        throw new CrypkiException("Invalid value for " + property + ": " + value);
    }

    @Override
    public boolean isCertRequestDataRequired() {
        return true;
    }

    @Override
    public void setAuthorizer(Authorizer authorizer) {
        this.authorizer = authorizer;
    }

    @Override
    public SSHCertificates generateCertificate(Principal principal, SSHCertRequest certRequest,
            SSHCertRecord certRecord, String certType, String signerKeyId) throws ServerResourceException {
        try {
            validate(certRequest);
            final String requestType = certRequest.getCertRequestMeta().getCertType();
            if (certType != null && !certType.equals(requestType)) {
                throw new CrypkiException(400, "SSH certificate type mismatch: " + requestType);
            }
            final String certificate;
            if (SSHConsts.CERT_TYPE_HOST.equals(requestType)) {
                certificate = generateHost(principal, certRequest, certRecord, signerKeyId);
            } else if (SSHConsts.CERT_TYPE_USER.equals(requestType)) {
                certificate = generateUser(principal, certRequest, signerKeyId);
            } else {
                throw new CrypkiException(400, "Unknown SSH certificate type: " + requestType);
            }
            return new SSHCertificates().setCertificates(List.of(new SSHCertificate().setCertificate(certificate)));
        } catch (RuntimeException ex) {
            throw serverException("Unable to generate SSH certificate", ex);
        }
    }

    private String generateHost(Principal principal, SSHCertRequest certRequest, SSHCertRecord certRecord,
            String signerKeyId) throws ServerResourceException {

        // without a principal the request is part of an instance register or
        // refresh, where the server has already validated the ssh principals

        SSHCertRequest request = certRequest;
        if (principal != null) {
            request = requestAuthorizer.authorizeHost(requireAuthorizer(), principal, certRequest, certRecord);
            validate(request);
        }

        // ssh clients support patterns in the principals of a host certificate

        final List<String> principals = request.getCertRequestData().getPrincipals();
        if (principals.stream().anyMatch(name -> WILDCARD.matcher(name).find())) {
            throw new CrypkiException(400, "Wildcards are not allowed in SSH host principals");
        }
        final String keyId = keyIds.host(hostRequester(principal, certRecord), request, hostKeyIdSuffix);
        final String certificate = minter.mintHost(caKey(SSHConsts.CERT_TYPE_HOST, signerKeyId),
                request.getCertRequestData().getPublicKey(), keyId, principals, hostValiditySecs);
        LOGGER.info("Issued SSH host certificate, key id: {}", keyId);
        return certificate;
    }

    private String generateUser(Principal principal, SSHCertRequest certRequest, String signerKeyId)
            throws ServerResourceException {

        if (principal == null) {
            throw new CrypkiException(403, "SSH user certificates require an authenticated principal");
        }

        // access checks can ignore case but login names never do, so authorize
        // and sign the same lower case names, as the ssh cert api already does

        final SSHCertRequestData requestData = certRequest.getCertRequestData();
        requestData.setPrincipals(requestData.getPrincipals().stream()
                .map(name -> name.toLowerCase(Locale.ROOT)).collect(Collectors.toList()));

        final SSHCertRequest request = requestAuthorizer.authorizeUser(requireAuthorizer(), principal, certRequest);
        validate(request);

        final SSHCertRequestData data = request.getCertRequestData();
        Map<String, String> criticalOptions = new TreeMap<>();
        if (data.getSources() != null && !data.getSources().isEmpty()) {
            criticalOptions.put("source-address", SSHSourceAddress.toOption(data.getSources()));
        }
        if (data.getCommand() != null && !data.getCommand().isEmpty()) {
            criticalOptions.put(SSHCertificateMinter.FORCE_COMMAND, data.getCommand());
        }
        final String keyId = keyIds.user(requester(principal), request);
        final String certificate = minter.mintUser(caKey(SSHConsts.CERT_TYPE_USER, signerKeyId),
                data.getPublicKey(), keyId, data.getPrincipals(), criticalOptions, userValiditySecs);
        LOGGER.info("Issued SSH user certificate to {}, key id: {}", principal.getFullName(), keyId);
        return certificate;
    }

    // the name of a role certificate principal is only its domain, so use the
    // principal that the role certificate was issued to if it's available

    private static String requester(Principal principal) {
        final String rolePrincipal = principal.getRolePrincipalName();
        return rolePrincipal == null || rolePrincipal.isEmpty() ? principal.getFullName() : rolePrincipal;
    }

    // for an instance register or refresh the server has verified the service

    private static String hostRequester(Principal principal, SSHCertRecord certRecord) {
        if (principal != null) {
            return requester(principal);
        }
        return certRecord == null ? null : certRecord.getService();
    }

    // also applied to the request returned by the authorizer

    private static void validate(SSHCertRequest request) {
        final SSHCertRequestData data = request.getCertRequestData();
        final SSHCertRequestMeta meta = request.getCertRequestMeta();
        if (data == null || meta == null) {
            throw new CrypkiException(400, "SSH certificate request data and meta are required");
        }
        if (data.getTouchPublicKey() != null && !data.getTouchPublicKey().isEmpty()) {
            throw new CrypkiException(400, "SSH touch public keys are not supported");
        }
        final List<String> principals = data.getPrincipals();
        if (principals == null || principals.isEmpty()) {
            throw new CrypkiException(400, "No SSH principals specified");
        }
        for (String principal : principals) {
            if (principal == null || !PRINCIPAL.matcher(principal).matches()) {
                throw new CrypkiException(400, "Invalid SSH principal");
            }
        }
    }

    private Authorizer requireAuthorizer() {
        if (authorizer == null) {
            throw new CrypkiException("Authorizer not set for SSH certificate authorization checks");
        }
        return authorizer;
    }

    private SSHCaKey caKey(String certType, String signerKeyId) {
        return caKeys.get(keyMap.resolve(certType, signerKeyId));
    }

    @Override
    public String getSignerCertificate(String certType, String signerKeyId) throws ServerResourceException {
        try {
            return caKey(certType, signerKeyId).toAuthorizedKey();
        } catch (RuntimeException ex) {
            throw serverException("Unable to get SSH signer certificate", ex);
        }
    }

    // the message is returned to the client, so it only has the reason if the
    // request is rejected. server errors can have the names of the backend keys

    private static ServerResourceException serverException(String message, RuntimeException ex) {
        LOGGER.error(message, ex);
        final int code = ex instanceof CrypkiException ? ((CrypkiException) ex).getCode()
                : ServerResourceException.INTERNAL_SERVER_ERROR;
        ServerResourceException converted = new ServerResourceException(code,
                code >= ServerResourceException.INTERNAL_SERVER_ERROR ? message : message + ": " + ex.getMessage());
        converted.initCause(ex);
        return converted;
    }
}
