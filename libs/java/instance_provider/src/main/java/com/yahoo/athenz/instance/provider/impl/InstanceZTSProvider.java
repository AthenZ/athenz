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
package com.yahoo.athenz.instance.provider.impl;

import com.nimbusds.jose.*;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.yahoo.athenz.auth.AuthorityConsts;
import com.yahoo.athenz.auth.KeyStore;
import com.yahoo.athenz.auth.token.PrincipalToken;
import com.yahoo.athenz.auth.token.Token;
import com.yahoo.athenz.auth.token.jwts.JwtsHelper;
import com.yahoo.athenz.auth.token.jwts.JwtsSigningKeyResolver;
import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.common.ServerCommonConsts;
import com.yahoo.athenz.common.server.db.RolesProvider;
import com.yahoo.athenz.common.server.dns.HostnameResolver;
import com.yahoo.athenz.common.server.util.PrincipalUtils;
import com.yahoo.athenz.common.server.util.ResourceUtils;
import com.yahoo.athenz.zms.Role;
import com.yahoo.athenz.zms.RoleMember;
import com.yahoo.athenz.instance.provider.InstanceConfirmation;
import com.yahoo.athenz.instance.provider.InstanceProvider;
import com.yahoo.athenz.instance.provider.ProviderResourceException;
import com.yahoo.athenz.zts.InstanceRegisterToken;
import org.eclipse.jetty.util.StringUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLContext;
import java.security.PrivateKey;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class InstanceZTSProvider implements InstanceProvider {

    private static final Logger LOGGER = LoggerFactory.getLogger(InstanceZTSProvider.class);
    private static final Pattern WHITESPACE_PATTERN = Pattern.compile("\\s+");
    private static final String URI_HOSTNAME_PREFIX = "athenz://hostname/";

    static final String ZTS_PROP_PROVIDER_JKWS_URI    = "athenz.zts.provider_jwks_uri";
    static final String ZTS_PROP_PROVIDER_DNS_SUFFIX  = "athenz.zts.provider_dns_suffix";
    static final String ZTS_PROP_PRINCIPAL_LIST       = "athenz.zts.provider_service_list";
    static final String ZTS_PROP_PRINCIPAL_ROLE       = "athenz.zts.provider_service_role";
    static final String ZTS_PROP_EXPIRY_TIME          = "athenz.zts.provider_token_expiry_time";
    static final String ZTS_PROP_USER_CERT_SKIP_SVC   = "athenz.zts.provider_user_cert_skip_service_check";

    static final String ZTS_PROVIDER_SERVICE  = "sys.auth.zts";

    public static final String HDR_TOKEN_JWT  = "jwt";

    public static final String CLAIM_PROVIDER    = "provider";
    public static final String CLAIM_DOMAIN      = "domain";
    public static final String CLAIM_SERVICE     = "service";
    public static final String CLAIM_CLIENT_ID   = "client_id";
    public static final String CLAIM_INSTANCE_ID = "instance_id";

    KeyStore keyStore = null;
    Set<String> dnsSuffixes = null;
    String provider = null;
    volatile SigningKey signingKey = null;
    Set<String> principals = null;
    String principalRoleDomain = null;
    String principalRoleName = null;
    RolesProvider rolesProvider = null;
    HostnameResolver hostnameResolver = null;
    ConfigurableJWTProcessor<SecurityContext> jwtProcessor = null;
    int expiryTime;
    boolean skipServiceCheckForUserCert = false;
    String userDomainPrefix = null;

    @Override
    public Scheme getProviderScheme() {
        return Scheme.CLASS;
    }

    @Override
    public void initialize(String provider, String providerEndpoint, SSLContext sslContext,
            KeyStore keyStore) {

        // save our provider name

        this.provider = provider;

        // obtain list of valid principals for this principal if
        // one is configured

        final String principalList = System.getProperty(ZTS_PROP_PRINCIPAL_LIST);
        if (principalList != null && !principalList.isEmpty()) {
            principals = new HashSet<>(Arrays.asList(principalList.split(",")));
        }

        // obtain the role name for principal validation if configured.
        // the expected format is <domain>:role.<role-name>

        final String principalRole = System.getProperty(ZTS_PROP_PRINCIPAL_ROLE);
        if (principalRole != null && !principalRole.isEmpty()) {
            int idx = principalRole.indexOf(AuthorityConsts.ROLE_SEP);
            if (idx != -1) {
                principalRoleDomain = principalRole.substring(0, idx);
                principalRoleName = principalRole.substring(idx + AuthorityConsts.ROLE_SEP.length());
            }
        }

        // determine the dns suffix. if this is not specified we'll just default to zts.athenz.cloud

        dnsSuffixes = new HashSet<>();
        String dnsSuffix = System.getProperty(ZTS_PROP_PROVIDER_DNS_SUFFIX, "zts.athenz.cloud");
        if (StringUtil.isEmpty(dnsSuffix)) {
            dnsSuffix = "zts.athenz.cloud";
        }
        dnsSuffixes.addAll(Arrays.asList(dnsSuffix.split(",")));

        this.keyStore = keyStore;

        // get expiry time for any generated tokens - default 30 mins

        final String expiryTimeStr = System.getProperty(ZTS_PROP_EXPIRY_TIME, "30");
        expiryTime = Integer.parseInt(expiryTimeStr);

        // check if we need to skip service check for user certificates

        skipServiceCheckForUserCert = Boolean.parseBoolean(
                System.getProperty(ZTS_PROP_USER_CERT_SKIP_SVC, "false"));
        if (skipServiceCheckForUserCert) {
            final String userDomain = System.getProperty(ServerCommonConsts.PROP_USER_DOMAIN,
                    ServerCommonConsts.USER_DOMAIN);
            userDomainPrefix = userDomain + ".";
        }

        // initialize our jwt processor

        jwtProcessor = JwtsHelper.getJWTProcessor(new JwtsSigningKeyResolver(System.getProperty(ZTS_PROP_PROVIDER_JKWS_URI), null));
    }

    static final class SigningKey {
        final String keyId;
        final JWSAlgorithm sigAlg;
        final JWSSigner signer;

        SigningKey(String keyId, JWSAlgorithm sigAlg, JWSSigner signer) {
            this.keyId = keyId;
            this.sigAlg = sigAlg;
            this.signer = signer;
        }
    }

    /**
     * Set the private key used to sign register tokens. May be called more than once,
     * e.g. when the server rotates its signing key; the key id, algorithm and signer
     * are replaced together.
     * @param key private key
     * @param keyId key identifier
     * @param sigAlg JWS signing algorithm
     */
    @Override
    public void setPrivateKey(PrivateKey key, String keyId, String sigAlg) {

        final JWSSigner signer;
        try {
            signer = JwtsHelper.getJWSSigner(key);
        } catch (JOSEException ex) {
            throw new IllegalArgumentException("Unable to create signer: " + ex.getMessage());
        }
        signingKey = new SigningKey(keyId, JWSAlgorithm.parse(sigAlg), signer);
    }

    @Override
    public void setHostnameResolver(HostnameResolver hostnameResolver) {
        this.hostnameResolver = hostnameResolver;
    }

    @Override
    public void setRolesProvider(RolesProvider rolesProvider) {
        this.rolesProvider = rolesProvider;
    }

    boolean isServiceAllowedForProvider(final String principal, final Map<String, String> instanceAttributes) {

        // if no configuration is provided, then all services are allowed

        if (principals == null && principalRoleDomain == null && principalRoleName == null) {
            return true;
        }

        // if configured, check if the request is from a user certificate
        // and if so, skip the service check

        if (skipServiceCheckForUserCert && isUserCertificateRequest(instanceAttributes)) {
            return true;
        }

        // first check if the service is in the static list of allowed services

        if (principals != null && principals.contains(principal)) {
            return true;
        }

        // the service is not in the static list of allowed services,
        // so we need to check if it is in the provider role

        if (rolesProvider == null || principalRoleDomain == null || principalRoleName == null) {
            return false;
        }

        try {
            Role role = rolesProvider.getRole(principalRoleDomain, principalRoleName,
                    false, false, false);
            if (role == null) {
                LOGGER.error("Principal role {}/{} not found", principalRoleDomain, principalRoleName);
                return false;
            }
            List<RoleMember> roleMembers = role.getRoleMembers();
            if (roleMembers == null) {
                return false;
            }
            long now = System.currentTimeMillis();
            for (RoleMember roleMember : roleMembers) {
                // skip if the role member is expired
                if (roleMember.getExpiration() != null && roleMember.getExpiration().millis() < now) {
                    continue;
                }
                // skip if the role member is disabled by the system
                if (roleMember.getSystemDisabled() != null && roleMember.getSystemDisabled() != 0) {
                    continue;
                }
                if (principal.equals(roleMember.getMemberName())) {
                    return true;
                }
            }
        } catch (Exception ex) {
            LOGGER.error("Unable to fetch role {}/{}: {}", principalRoleDomain,
                    principalRoleName, ex.getMessage());
        }
        return false;
    }

    boolean isUserCertificateRequest(final Map<String, String> instanceAttributes) {

        final String subjectDn = InstanceUtils.getInstanceProperty(instanceAttributes,
                InstanceProvider.ZTS_INSTANCE_CERT_SUBJECT_DN);
        if (StringUtil.isEmpty(subjectDn)) {
            return false;
        }

        final String cn = Crypto.extractX509DNCommonName(subjectDn);
        if (StringUtil.isEmpty(cn)) {
            return false;
        }

        return PrincipalUtils.isUserDomainPrincipal(cn, userDomainPrefix, null);
    }

    private ProviderResourceException forbiddenError(String message) {
        LOGGER.error(message);
        return new ProviderResourceException(ProviderResourceException.FORBIDDEN, message);
    }

    @Override
    public InstanceConfirmation confirmInstance(InstanceConfirmation confirmation) throws ProviderResourceException {
        return validateInstanceRequest(confirmation, true);
    }

    @Override
    public InstanceConfirmation refreshInstance(InstanceConfirmation confirmation) throws ProviderResourceException {
        return validateInstanceRequest(confirmation, false);
    }

    InstanceConfirmation validateInstanceRequest(InstanceConfirmation confirmation, boolean registerInstance)
            throws ProviderResourceException {

        // we need to validate the token which is our attestation
        // data for the service requesting a certificate

        final String instanceDomain = confirmation.getDomain();
        final String instanceService = confirmation.getService();

        final Map<String, String> instanceAttributes = confirmation.getAttributes();

        // make sure this service has been configured to be supported
        // by this zts provider - either in the static list or in the
        // configured role. if neither is configured, then all services
        // are allowed.

        if (!isServiceAllowedForProvider(instanceDomain + "." + instanceService, instanceAttributes)) {
            throw forbiddenError("Service not authorized to be launched by ZTS Provider");
        }

        // now we can validate the instance request

        final String csrPublicKey = InstanceUtils.getInstanceProperty(instanceAttributes,
                InstanceProvider.ZTS_INSTANCE_CSR_PUBLIC_KEY);

        // we're supporting two attestation data models with our provider
        // 1) public / private key pair with service tokens - these
        //    are always starting with v=S1;... string
        // 2) provider registration tokens - using jwts

        final String attestationData = confirmation.getAttestationData();
        if (StringUtil.isEmpty(attestationData)) {
            throw forbiddenError("Service credentials not provided");
        }

        boolean tokenValidated;
        Map<String, String> attributes;
        StringBuilder errMsg = new StringBuilder(256);
        if (attestationData.startsWith("v=S1;")) {

            // set our cert attributes in the return object
            // for ZTS we do not allow refresh of those certificates

            attributes = new HashMap<>();
            attributes.put(InstanceProvider.ZTS_CERT_REFRESH, "false");

            tokenValidated = validateServiceToken(attestationData, instanceDomain,
                    instanceService, csrPublicKey, errMsg);

        } else {

            // for token based request we do support refresh operation

            attributes = Collections.emptyMap();

            final String instanceId = InstanceUtils.getInstanceProperty(instanceAttributes,
                    InstanceProvider.ZTS_INSTANCE_ID);
            tokenValidated = validateRegisterToken(attestationData, instanceDomain,
                    instanceService, instanceId, registerInstance, errMsg);
        }

        if (!tokenValidated) {
            LOGGER.error(errMsg.toString());
            throw forbiddenError("Unable to validate Certificate Request Auth Token");
        }

        final String clientIp = InstanceUtils.getInstanceProperty(instanceAttributes,
                InstanceProvider.ZTS_INSTANCE_CLIENT_IP);
        final String sanIpStr = InstanceUtils.getInstanceProperty(instanceAttributes,
                InstanceProvider.ZTS_INSTANCE_SAN_IP);
        final String hostname = InstanceUtils.getInstanceProperty(instanceAttributes,
                InstanceProvider.ZTS_INSTANCE_HOSTNAME);
        final String sanUri   = InstanceUtils.getInstanceProperty(instanceAttributes,
                InstanceProvider.ZTS_INSTANCE_SAN_URI);

        // validate the IP address if one is provided

        String[] sanIps = null;
        if (sanIpStr != null && !sanIpStr.isEmpty()) {
            sanIps = sanIpStr.split(",");
        }

        if (!validateSanIp(sanIps, clientIp)) {
            throw forbiddenError("Unable to validate request IP address");
        }

        // validate the hostname in payload
        // IP in clientIP can be NATed. For validating hostname, rely on sanIPs, which come
        // from the client, and are already matched with clientIp

        if (!validateHostname(hostname, sanIps)) {
            throw forbiddenError("Unable to validate certificate request hostname");
        }

        // validate san URI
        if (!validateSanUri(sanUri, hostname)) {
            throw forbiddenError("Unable to validate certificate request URI hostname");
        }

        // validate the certificate san DNS names

        StringBuilder instanceId = new StringBuilder(256);
        if (!InstanceUtils.validateCertRequestSanDnsNames(instanceAttributes, instanceDomain,
                instanceService, dnsSuffixes, null, null, false, instanceId, null)) {
            throw forbiddenError("Unable to validate certificate request DNS");
        }

        confirmation.setAttributes(attributes);
        return confirmation;
    }

    @Override
    public InstanceRegisterToken getInstanceRegisterToken(InstanceConfirmation details) throws ProviderResourceException {

        // ZTS Server has already verified that the caller has update
        // rights over the given service so we'll just generate
        // an instance register token and return to the client

        final String principal = InstanceUtils.getInstanceProperty(details.getAttributes(),
                InstanceProvider.ZTS_REQUEST_PRINCIPAL);
        final String instanceId = InstanceUtils.getInstanceProperty(details.getAttributes(),
                InstanceProvider.ZTS_INSTANCE_ID);
        final String tokenId = UUID.randomUUID().toString();

        // first we'll generate and sign our token

        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .jwtID(tokenId)
                .subject(ResourceUtils.serviceResourceName(details.getDomain(), details.getService()))
                .issueTime(Date.from(Instant.now()))
                .issuer(provider)
                .audience(provider)
                .claim(CLAIM_PROVIDER, details.getProvider())
                .claim(CLAIM_DOMAIN, details.getDomain())
                .claim(CLAIM_SERVICE, details.getService())
                .claim(CLAIM_INSTANCE_ID, instanceId)
                .claim(CLAIM_CLIENT_ID, principal)
                .build();

        final SigningKey key = signingKey;
        try {
            SignedJWT signedJWT = new SignedJWT(
                    new JWSHeader.Builder(key.sigAlg)
                            .keyID(key.keyId)
                            .type(new JOSEObjectType(HDR_TOKEN_JWT))
                            .build(),
                    claimsSet);
            signedJWT.sign(key.signer);
            final String registerToken = signedJWT.serialize();

            // finally return our token to the caller

            return new InstanceRegisterToken()
                    .setProvider(details.getProvider())
                    .setDomain(details.getDomain())
                    .setService(details.getService())
                    .setAttestationData(registerToken);
        } catch (JOSEException ex) {
            LOGGER.error("Unable to sign register token: {}", ex.getMessage());
            throw new ProviderResourceException(ProviderResourceException.INTERNAL_SERVER_ERROR, "Unable to sign register token");
        }
    }

    /**
     * verifies that at least one of the sanIps matches clientIp
     * @param sanIps an array of SAN IPs
     * @param clientIp the client IP address
     * @return true if sanIps is null or one of the sanIps matches. false otherwise
     */
    boolean validateSanIp(final String[] sanIps, final String clientIp) {

        LOGGER.debug("Validating sanIps: {}, clientIp: {}", sanIps, clientIp);

        // if we have an IP specified in the CSR, one of the sanIp must match our client IP
        if (sanIps == null || sanIps.length == 0) {
            return true;
        }

        if (clientIp == null || clientIp.isEmpty()) {
            return false;
        }

        // It's possible both ipv4, ipv6 addresses are mentioned in sanIP
        for (String sanIp: sanIps) {
            if (sanIp.equals(clientIp)) {
                return true;
            }
        }

        LOGGER.error("Unable to match sanIp: {} with clientIp:{}", sanIps, clientIp);
        return false;
    }

    /**
     * returns true if an empty hostname attribute is passed
     * returns true if a non-empty hostname attribute is passed and all IPs
     * passed in sanIp match the IPs that hostname resolves to.
     * returns false in all other cases
     * @param hostname host name to check against specified IPs
     * @param sanIps list of IPs to check against the specified hostname
     * @return true or false
     */
    boolean validateHostname(final String hostname, final String[] sanIps) {

        LOGGER.debug("Validating hostname: {}, sanIps: {}", hostname, sanIps);

        if (hostname == null || hostname.isEmpty()) {
            LOGGER.info("Request contains no hostname entry for validation");
            // if more than one sanIp is passed, all sanIPs must map to hostname, and hostname is a must
            if (sanIps != null && sanIps.length > 1) {
                LOGGER.error("SanIps:{} > 1, and hostname is empty", sanIps.length);
                return false;
            }
            return true;
        }

        // IP in clientIp can be NATed. Rely on sanIp, which comes from the
        // client, and is already matched with clientIp
        // sanIp should be non-empty

        if (sanIps == null || sanIps.length == 0) {
            LOGGER.error("Request contains no sanIp entry for hostname:{} validation", hostname);
            return false;
        }

        // All entries in sanIP must be one of the IPs that hostname resolves

        Set<String>  hostIps = hostnameResolver.getAllByName(hostname);
        for (String sanIp: sanIps) {
            if (!hostIps.contains(sanIp)) {
                LOGGER.error("One of sanIp: {} is not present in HostIps: {}", hostIps, sanIps);
                return false;
            }
        }

        return true;
    }

    /**
     * verifies if sanUri contains athenz://hostname/, the value matches the hostname
     * @param sanUri the SAN URI that includes athenz hostname
     * @param hostname name of the host to check against
     * @return true if there is no SAN URI or the hostname is included in it, otherwise false
     */
    boolean validateSanUri(final String sanUri, final String hostname) {

        LOGGER.debug("Validating sanUri: {}, hostname: {}", sanUri, hostname);

        if (sanUri == null || sanUri.isEmpty()) {
            LOGGER.info("Request contains no sanURI to verify");
            return true;
        }

        for (String uri: sanUri.split(",")) {
            int idx = uri.indexOf(URI_HOSTNAME_PREFIX);
            if (idx != -1) {
                if (!uri.substring(idx + URI_HOSTNAME_PREFIX.length()).equals(hostname)) {
                    LOGGER.error("SanURI: {} does not contain hostname: {}", sanUri, hostname);
                    return false;
                }
            }
        }

        return true;
    }

    boolean validateServiceToken(final String signedToken, final String domainName,
            final String serviceName, final String csrPublicKey, StringBuilder errMsg) {
        
        final PrincipalToken serviceToken = authenticate(signedToken, keyStore, csrPublicKey, errMsg);
        if (serviceToken == null) {
            return false;
        }
        
        // verify that domain and service name match
        
        if (!serviceToken.getDomain().equalsIgnoreCase(domainName)) {
            errMsg.append("validate failed: domain mismatch: ").
                append(serviceToken.getDomain()).append(" vs. ").append(domainName);
            return false;
        }
        
        if (!serviceToken.getName().equalsIgnoreCase(serviceName)) {
            errMsg.append("validate failed: service mismatch: ").
                append(serviceToken.getName()).append(" vs. ").append(serviceName);
            return false;
        }

        return true;
    }

    boolean validateRegisterToken(final String jwToken, final String domainName, final String serviceName,
                                  final String instanceId, boolean registerInstance, StringBuilder errMsg) {

        if (jwtProcessor == null) {
            errMsg.append("JWT Processor not initialized");
            return false;
        }

        JWTClaimsSet claimsSet;
        try {
            claimsSet = jwtProcessor.process(jwToken, null);
        } catch (Exception ex) {
            errMsg.append("validateRegisterToken failed: ").append(ex.getMessage());
            return false;
        }

        // verify that token audience is set for our service

        if (!ZTS_PROVIDER_SERVICE.equals(JwtsHelper.getAudience(claimsSet))) {
            errMsg.append("token audience is not ZTS provider: ").append(JwtsHelper.getAudience(claimsSet));
            return false;
        }

        // need to verify that the issue time is not before our expiry
        // only for register requests.

        if (registerInstance) {
            Date issueDate = claimsSet.getIssueTime();
            if (issueDate == null || issueDate.getTime() < System.currentTimeMillis() -
                    TimeUnit.MINUTES.toMillis(expiryTime)) {
                errMsg.append("token is already expired, issued at: ").append(issueDate);
                return false;
            }
        }

        // verify provider, domain, service, and instance id values

        if (!domainName.equals(JwtsHelper.getStringClaim(claimsSet, CLAIM_DOMAIN))) {
            errMsg.append("invalid domain name in token: ").append(JwtsHelper.getStringClaim(claimsSet, CLAIM_DOMAIN));
            return false;
        }
        if (!serviceName.equals(JwtsHelper.getStringClaim(claimsSet, CLAIM_SERVICE))) {
            errMsg.append("invalid service name in token: ").append(JwtsHelper.getStringClaim(claimsSet, CLAIM_SERVICE));
            return false;
        }
        if (!instanceId.equals(JwtsHelper.getStringClaim(claimsSet, CLAIM_INSTANCE_ID))) {
            errMsg.append("invalid instance id in token: ").append(JwtsHelper.getStringClaim(claimsSet, CLAIM_INSTANCE_ID));
            return false;
        }
        if (!ZTS_PROVIDER_SERVICE.equals(JwtsHelper.getStringClaim(claimsSet, CLAIM_PROVIDER))) {
            errMsg.append("invalid provider name in token: ").append(JwtsHelper.getStringClaim(claimsSet, CLAIM_PROVIDER));
            return false;
        }

        return true;
    }

    PrincipalToken authenticate(final String signedToken, KeyStore keyStore,
            final String csrPublicKey, StringBuilder errMsg) {

        PrincipalToken serviceToken;
        try {
            serviceToken = new PrincipalToken(signedToken);
        } catch (IllegalArgumentException ex) {
            errMsg.append("authenticate failed: Invalid token: exc=").
                    append(ex.getMessage()).append(" : credential=").
                    append(Token.getUnsignedToken(signedToken));
            LOGGER.error(errMsg.toString());
            return null;
        }

        // before authenticating verify that this is not an authorized
        // service token

        if (serviceToken.getAuthorizedServices() != null) {
            errMsg.append("authenticate failed: authorized service token")
                    .append(" : credential=").append(Token.getUnsignedToken(signedToken));
            LOGGER.error(errMsg.toString());
            return null;
        }

        final String tokenDomain = serviceToken.getDomain().toLowerCase();
        final String tokenName = serviceToken.getName().toLowerCase();

        // get the public key for this token to validate signature

        final String publicKey = keyStore.getPublicKey(tokenDomain, tokenName,
                serviceToken.getKeyId());

        if (!serviceToken.validate(publicKey, 300, false, errMsg)) {
            return null;
        }

        // finally we want to make sure the public key in the csr
        // matches the public key registered in Athenz

        if (!validatePublicKeys(publicKey, csrPublicKey)) {
            errMsg.append("CSR and Athenz public key mismatch");
            LOGGER.error(errMsg.toString());
            return null;
        }

        return serviceToken;
    }

    public boolean validatePublicKeys(final String athenzPublicKey, final String csrPublicKey) {

        // we are going to remove all whitespace, new lines
        // in order to compare the pem encoded keys

        Matcher matcher = WHITESPACE_PATTERN.matcher(athenzPublicKey);
        final String normAthenzPublicKey = matcher.replaceAll("");

        matcher = WHITESPACE_PATTERN.matcher(csrPublicKey);
        final String normCsrPublicKey = matcher.replaceAll("");

        return normAthenzPublicKey.equals(normCsrPublicKey);
    }
}
