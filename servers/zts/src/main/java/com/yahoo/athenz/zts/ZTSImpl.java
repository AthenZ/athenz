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
package com.yahoo.athenz.zts;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import com.google.common.primitives.Bytes;
import com.yahoo.athenz.auth.*;
import com.yahoo.athenz.auth.impl.CertificateAuthority;
import com.yahoo.athenz.auth.impl.PrincipalIdentityIssuer;
import com.yahoo.athenz.auth.token.*;
import com.yahoo.athenz.auth.token.jwts.JwtsHelper;
import com.yahoo.athenz.auth.token.jwts.JwtsResolver;
import com.yahoo.athenz.auth.util.AthenzUtils;
import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.auth.util.CryptoException;
import com.yahoo.athenz.auth.util.StringUtils;
import com.yahoo.athenz.common.ServerCommonConsts;
import com.yahoo.athenz.common.config.AuthzDetailsEntity;
import com.yahoo.athenz.common.config.AuthzDetailsEntityList;
import com.yahoo.athenz.common.metrics.Metric;
import com.yahoo.athenz.common.metrics.MetricFactory;
import com.yahoo.athenz.common.server.cert.CertificateDataValidator;
import com.yahoo.athenz.common.server.cert.CertificateDataValidatorFactory;
import com.yahoo.athenz.common.server.cert.Priority;
import com.yahoo.athenz.common.server.cert.X509CertRecord;
import com.yahoo.athenz.common.server.cert.X509CertEmailValidator;
import com.yahoo.athenz.common.server.cert.X509CertEmailValidatorFactory;
import com.yahoo.athenz.common.server.dns.HostnameResolver;
import com.yahoo.athenz.common.server.dns.HostnameResolverFactory;
import com.yahoo.athenz.common.server.external.ExternalCredentialsProvider;
import com.yahoo.athenz.common.server.external.IdTokenSigner;
import com.yahoo.athenz.common.server.identity.SelfIdentityStoreFactory;
import com.yahoo.athenz.common.server.log.AuditLogger;
import com.yahoo.athenz.common.server.log.AuditLoggerFactory;
import com.yahoo.athenz.common.server.notification.NotificationManager;
import com.yahoo.athenz.common.server.notification.NotificationConverterCommon;
import com.yahoo.athenz.common.server.rest.Http;
import com.yahoo.athenz.common.server.rest.Http.AuthorityList;
import com.yahoo.athenz.common.server.ServerResourceException;
import com.yahoo.athenz.common.server.spiffe.SpiffeUriManager;
import com.yahoo.athenz.common.server.ssh.SSHCertRecord;
import com.yahoo.athenz.common.server.status.StatusCheckException;
import com.yahoo.athenz.common.server.status.StatusChecker;
import com.yahoo.athenz.common.server.status.StatusCheckerFactory;
import com.yahoo.athenz.common.server.store.ChangeLogStore;
import com.yahoo.athenz.common.server.store.ChangeLogStoreFactory;
import com.yahoo.athenz.common.server.util.ConfigProperties;
import com.yahoo.athenz.common.server.util.PrincipalUtils;
import com.yahoo.athenz.common.server.util.ResourceUtils;
import com.yahoo.athenz.common.server.util.ServletRequestUtil;
import com.yahoo.athenz.common.server.util.config.dynamic.DynamicConfigBoolean;
import com.yahoo.athenz.common.server.util.config.dynamic.DynamicConfigInteger;
import com.yahoo.athenz.common.server.util.config.dynamic.DynamicConfigLong;
import com.yahoo.athenz.common.server.util.config.providers.ConfigProviderFile;
import com.yahoo.athenz.common.server.workload.WorkloadRecord;
import com.yahoo.athenz.common.utils.SignUtils;
import com.yahoo.athenz.common.utils.X509CertUtils;
import com.yahoo.athenz.instance.provider.InstanceConfirmation;
import com.yahoo.athenz.instance.provider.InstanceProvider;
import com.yahoo.athenz.instance.provider.ProviderResourceException;
import com.yahoo.athenz.instance.provider.impl.InstanceUtils;
import com.yahoo.athenz.zms.DomainData;
import com.yahoo.athenz.zms.PolicyBundle;
import com.yahoo.athenz.zms.RoleMeta;
import com.yahoo.athenz.zms.TagValueList;
import com.yahoo.athenz.zts.bundle.PolicyBundleArchiveBuilder;
import com.yahoo.athenz.zts.bundle.SignatureHasher;
import com.yahoo.athenz.zts.cache.DataCache;
import com.yahoo.athenz.zts.cert.*;
import com.yahoo.athenz.zts.notification.ZTSNotificationTaskFactory;
import com.yahoo.athenz.zts.store.CloudStore;
import com.yahoo.athenz.zts.store.DataStore;
import com.yahoo.athenz.zts.token.*;
import com.yahoo.athenz.zts.token.AccessTokenRequest.RequestType;
import com.yahoo.athenz.zts.transportrules.TransportRulesProcessor;
import com.yahoo.athenz.zts.utils.UserIdentityTimeout;
import com.yahoo.athenz.zts.utils.ZTSUtils;
import com.yahoo.rdl.*;
import com.yahoo.rdl.Validator.Result;
import jakarta.servlet.ServletContext;
import jakarta.ws.rs.ext.RuntimeDelegate;
import org.apache.hc.core5.net.InetAddressUtils;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.eclipse.jetty.util.StringUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.core.EntityTag;
import jakarta.ws.rs.core.Response;
import java.io.File;
import java.io.IOException;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import com.fasterxml.jackson.core.StreamReadConstraints;

import javax.crypto.SecretKey;

import static com.yahoo.athenz.common.server.util.config.ConfigManagerSingleton.CONFIG_MANAGER;

/**
 * An implementation of ZTS.
 */
public class ZTSImpl implements ZTSHandler {

    private static String ROOT_DIR;

    protected DataStore dataStore;
    protected CloudStore cloudStore;
    protected InstanceCertManager instanceCertManager;
    protected InstanceProviderManager instanceProviderManager;
    protected Metric metric = null;
    protected Schema schema = null;
    protected ServerPrivateKey privateOrigKey = null;
    protected ServerPrivateKey privateECKey = null;
    protected ServerPrivateKey privateRSAKey = null;
    protected String keyAlgoForJsonWebObjects;
    protected String keyAlgoForProprietaryObjects;
    protected String keyAlgoForPlugins;
    protected String keyAlgoForInstanceProviders;
    protected PrivateKeyStore privateKeyStore = null;
    protected HostnameResolver hostnameResolver = null;
    protected SelfIdentityManager selfIdentityManager = null;
    protected int roleTokenDefaultTimeout;
    protected int roleTokenMaxTimeout;
    protected int idTokenMaxTimeout;
    protected int idTokenDefaultTimeout;
    protected int jagTokenUserMaxTimeout;
    protected int jagTokenServiceMaxTimeout;
    protected DynamicConfigLong x509CertRefreshResetTime;
    protected long signedPolicyTimeout;
    protected static String serverHostName = null;
    protected AuditLogger auditLogger = null;
    protected Authority userAuthority = null;
    protected String serverRegion = null;
    protected String userDomain;
    protected String userDomainPrefix;
    protected String userDomainAlias;
    protected String userDomainAliasPrefix;
    protected boolean leastPrivilegePrincipal = false;
    protected boolean logUnrequestedRolesEnabled = false;
    protected Set<String> authorizedProxyUsers = null;
    protected Set<String> validUserX509CertSignerKeyIds = null;
    protected Set<String> validExternalMemberX509CertSignerKeyIds = null;
    protected Set<String> validServiceX509CertSignerKeyIds = null;
    protected Set<String> validCertSubjectOrgValues = null;
    protected Set<String> validCertSubjectOrgUnitValues = null;
    protected List<String> validateServiceSkipDomains;
    protected boolean secureRequestsOnly = true;
    protected int svcTokenTimeout = 86400;
    protected Set<String> authFreeUriSet = null;
    protected List<Pattern> authFreeUriList = null;
    protected int httpPort;
    protected int httpsPort;
    protected int oidcPort;
    protected int statusPort;
    protected boolean statusCertSigner = false;
    protected Status successServerStatus = null;
    protected boolean includeRoleCompleteFlag = true;
    protected boolean introspectSupportEnabled = false;
    protected boolean dpopEnabled = false;
    protected DPoPProofValidator dpopProofValidator = null;
    protected DynamicConfigBoolean readOnlyMode;
    protected boolean verifyCertRequestIP = false;
    protected boolean verifyCertSubjectOU = false;
    protected DynamicConfigBoolean validateInstanceServiceIdentity;
    protected DynamicConfigBoolean validateUserAuthorityPrincipals;
    protected DynamicConfigBoolean policyBundleEnabled;
    protected String ztsOAuthIssuer;
    protected File healthCheckFile = null;
    protected int maxAuthzDetailsLength;
    protected boolean enableWorkloadStore = false;
    protected AuthzDetailsEntityList systemAuthzDetails = null;
    protected ObjectMapper jsonMapper;
    protected OpenIDConfig openIDConfig;
    protected OpenIDConfig oidcPortConfig;
    protected OAuthConfig oauthConfig;
    protected String ztsOpenIDIssuer;
    protected String ztsOIDCPortIssuer;
    protected String redirectUriSuffix;
    protected Info serverInfo = null;
    protected AthenzJWKConfig jwkConfig;
    private long lastAthenzJWKUpdateTime = 0;
    protected int millisBetweenAthenzJWKUpdates = 0;
    private final Object updateJWKMutex = new Object();
    protected ExternalCredentialsManager externalCredentialsManager;
    protected DynamicConfigInteger serviceCertDefaultExpiryMins;
    protected SpiffeUriManager spiffeUriManager;
    protected SecretKey serviceCredsEncryptionKey = null;
    protected String serviceCredsEncryptionAlgorithm = null;
    protected boolean jwtCurveRfcSupportOnly = false;
    protected TokenConfigOptions tokenConfigOptions = null;
    protected ProviderConfigManager providerConfigManager;
    protected IssuerResolver issuerResolver;
    protected boolean instanceRegisterTokenTypeJWT = false;
    protected PrincipalIdentityIssuer principalIdentityIssuer;
    protected String ztsMetricCounterName;
    protected String ztsMetricLatencyName;
    protected String userCertProvider;
    protected String externalMemberCertProvider;
    protected int externalMemberCertMaxTimeout;
    protected int externalMemberCertDefaultTimeout;
    protected boolean validateRoleCertDnsNames = false;
    protected boolean validateCertUriSchemes = false;
    protected Set<String> externalMemberCertAllowedDomains = Collections.emptySet();
    private UserIdentityTimeout userIdentityTimeoutManager;

    private static final String TYPE_DOMAIN_NAME = "DomainName";
    private static final String TYPE_SIMPLE_NAME = "SimpleName";
    private static final String TYPE_ENTITY_NAME = "EntityName";
    private static final String TYPE_ENTITY_LIST = "EntityList";
    private static final String TYPE_SERVICE_NAME = "ServiceName";
    private static final String TYPE_PRINCIPAL_NAME = "PrincipalName";
    private static final String TYPE_INSTANCE_REGISTER_INFO = "InstanceRegisterInformation";
    private static final String TYPE_INSTANCE_REFRESH_INFO = "InstanceRefreshInformation";
    private static final String TYPE_INSTANCE_REFRESH_REQUEST = "InstanceRefreshRequest";
    private static final String TYPE_ROLE_CERTIFICATE_REQUEST = "RoleCertificateRequest";
    private static final String TYPE_USER_CERTIFICATE_REQUEST = "UserCertificateRequest";
    private static final String TYPE_EXTERNAL_MEMBER_CERTIFICATE_REQUEST = "ExternalMemberCertificateRequest";
    private static final String TYPE_SSH_CERT_REQUEST = "SSHCertRequest";
    private static final String TYPE_COMPOUND_NAME = "CompoundName";
    private static final String TYPE_RESOURCE_NAME = "ResourceName";
    private static final String TYPE_PATH_ELEMENT = "PathElement";
    private static final String TYPE_EXTERNAL_MEMBER_NAME = "ExternalMemberName";
    private static final String TYPE_AWS_ARN_ROLE_NAME = "AWSArnRoleName";
    private static final String TYPE_SIGNED_POLICY_REQUEST = "SignedPolicyRequest";
    private static final String TYPE_EXTERNAL_CREDENTIALS_REQUEST = "ExternalCredentialsRequest";

    private static final String ZTS_ROLE_TOKEN_VERSION = "Z1";

    private static final long ZTS_NTOKEN_DEFAULT_EXPIRY = TimeUnit.SECONDS.convert(2, TimeUnit.HOURS);
    private static final long ZTS_NTOKEN_MAX_EXPIRY = TimeUnit.SECONDS.convert(7, TimeUnit.DAYS);

    private static final String KEY_TYPE = "type";
    private static final String KEY_TOKEN = "token";

    private static final String OAUTH_GRANT_CREDENTIALS = "client_credentials";
    private static final String OAUTH_BEARER_TOKEN = "Bearer";
    private static final String OAUTH_DPOP_TOKEN = DPoPProof.TOKEN_TYPE;
    private static final String OAUTH_NA_TOKEN = "N_A";
    private static final String OAUTH_JAG_TOKEN = "urn:ietf:params:oauth:token-type:id-jag";

    private static final String USER_AGENT_HDR = "User-Agent";

    private static final String ACCESS_LOG_ADDL_QUERY = "com.yahoo.athenz.uri.addl_query";
    private static final int JAG_ACCESS_LOG_VALUE_MAX_LENGTH = 256;
    private static final String JAG_ACCESS_LOG_TRUNCATED_MARKER = "...%5Btruncated%5D";

    private static final String SYS_AUTH = "sys.auth";

    private static final byte[] PERIOD = {46};

    private static final Logger LOGGER = LoggerFactory.getLogger(ZTSImpl.class);

    protected Http.AuthorityList authorities = null;
    protected ZTSAuthorizer authorizer;
    protected static Validator validator;
    protected NotificationManager notificationManager = null;
    protected StatusChecker statusChecker = null;
    protected CertificateDataValidator certificateDataValidator = null;
    protected X509CertEmailValidator certEmailValidator = null;

    private static final RuntimeDelegate.HeaderDelegate<EntityTag> ENTITY_TAG_HEADER_DELEGATE =
            RuntimeDelegate.getInstance().createHeaderDelegate(EntityTag.class);

    enum AthenzObject {
        INSTANCE_REGISTER_INFO {
            void convertToLowerCase(Object obj) {
                InstanceRegisterInformation info = (InstanceRegisterInformation) obj;
                info.setDomain(info.getDomain().toLowerCase());
                info.setService(info.getService().toLowerCase());
                info.setProvider(info.getProvider().toLowerCase());
            }
        },
        LIST {
            void convertToLowerCase(Object obj) {
                @SuppressWarnings("unchecked")
                List<String> list = (List<String>) obj;
                if (list != null) {
                    ListIterator<String> iter = list.listIterator();
                    while (iter.hasNext()) {
                        iter.set(iter.next().toLowerCase());
                    }
                }
            }
        },
        SSH_CERT_REQUEST {
            void convertToLowerCase(Object obj) {
                SSHCertRequest req = (SSHCertRequest) obj;
                LIST.convertToLowerCase(req.getCertRequestData().getPrincipals());
                req.getCertRequestMeta().setRequestor(req.getCertRequestMeta().getRequestor().toLowerCase());
            }
        };

        abstract void convertToLowerCase(Object obj);
    }

    enum ServiceX509RefreshRequestStatus {
        SUCCESS, DNS_NAME_MISMATCH, PUBLIC_KEY_MISMATCH, IP_NOT_ALLOWED
    }

    public ZTSImpl() {
        this(null, null);
    }

    public ZTSImpl(CloudStore implCloudStore, DataStore implDataStore) {

        // before doing anything else we need to load our
        // system properties from our config file

        loadSystemProperties();

        // let's first get our server hostname

        ZTSImpl.serverHostName = getServerHostName();

        // create our json mapper

        loadJsonMapper();

        // before we do anything we need to load our configuration
        // settings

        loadConfigurationSettings();

        // load system authorization details

        loadSystemAuthorizationDetails();

        // load our schema validator - we need this before we initialize
        // our store, if necessary

        loadSchemaValidator();

        // let's load our audit logger

        loadAuditLogger();

        // load any configured authorities to authenticate principals

        loadAuthorities();

        // we need a private key to sign any tokens and documents

        loadServicePrivateKey();

        // check if we need to load any metric support for stats

        loadMetricObject();

        // check if we need to load our hostname resolver for cert requests

        loadHostnameResolver();

        // create our cloud store if configured

        cloudStore = (implCloudStore == null) ? new CloudStore(privateKeyStore) : implCloudStore;

        // create our change log store

        if (implDataStore == null) {
            String homeDir = System.getProperty(ZTSConsts.ZTS_PROP_CHANGE_LOG_STORE_DIR,
                    getRootDir() + "/var/zts_server");
            ChangeLogStore clogStore = getChangeLogStore(homeDir);

            // create our data store. we must have our cloud store and private
            // key details already retrieved at this point

            dataStore = new DataStore(clogStore, cloudStore, metric);

            // set the service credentials key/algorithm

            dataStore.setServiceCredentialsKey(serviceCredsEncryptionKey, serviceCredsEncryptionAlgorithm);

            // Initialize our storage subsystem which would load all data into
            // memory and if necessary retrieve the data from ZMS. It will also
            // create the thread to monitor for changes from ZMS

            dataStore.init();

        } else {
            dataStore = implDataStore;
        }

        // set our authorizer

        authorizer = new ZTSAuthorizer(dataStore);

        // create our instance certificate and provider managers

        instanceCertManager = new InstanceCertManager(privateKeyStore, authorizer, hostnameResolver, readOnlyMode);

        // load the certificate data validator if configured

        loadCertificateDataValidator();

        // load spiffe uri validators

        spiffeUriManager = new SpiffeUriManager();

        // issue our own identity before the provider manager loads the
        // provider client ssl context that may be using those files. the
        // certificate data validator and spiffe uri validators must be
        // loaded already since the request is validated with them

        loadSelfIdentityManager();

        instanceProviderManager = new InstanceProviderManager(dataStore,
                ZTSUtils.getAthenzServerSSLContext(privateKeyStore),
                ZTSUtils.getAthenzProviderClientSSLContext(privateKeyStore),
                getServerPrivateKey(keyAlgoForInstanceProviders), dataStore, authorizer, this);

        // make sure to set the keystore for any instance that requires it

        setAuthorityKeyStore();

        // initialize our notification manager

        setNotificationManager();

        // load the StatusChecker

        loadStatusChecker();

        // load the certificate email validator if configured

        loadX509CertEmailValidator();

        // setup open id and oauth config objects

        setupMetaConfigObjects();

        // load Athenz JWK configuration

        loadAthenzJWK();

        // initialize our external credentials providers

        externalCredentialsManager = new ExternalCredentialsManager(authorizer);

        // initialize our issuer resolver

        issuerResolver = new IssuerResolver(ztsOAuthIssuer, ztsOpenIDIssuer, ztsOIDCPortIssuer, oidcPort, httpsPort);

        // create our external provider config manager

        loadExternalProviderConfigManager();

        // load our DPoP proof validator if enabled. this must be done after
        // the issuer resolver is created since the allowed htu values are
        // derived from our configured issuers

        loadDPoPProofValidator();

        // load our principal identity issuer

        principalIdentityIssuer = new PrincipalIdentityIssuer(System.getProperty(ZTSConsts.ZTS_PROP_PRINCIPAL_IDENTITY_ISSUER_MAP_FNAME));

        // load our user cert timeout manager

        userIdentityTimeoutManager = new UserIdentityTimeout(dataStore, userDomain);
    }

    void loadExternalProviderConfigManager() {

        providerConfigManager = new ProviderConfigManager(System.getProperty(ZTSConsts.ZTS_PROP_PROVIDER_CONFIG_FILE));

        // we're always going to add our own zts server as the last entry
        // in case our config files are not updated thus we need to extract
        // the public keys from ourselves directly

        List<JwtsResolver> jwtsResolvers = providerConfigManager.getJwtsResolvers();
        jwtsResolvers.add(new JwtsResolver(ztsOpenIDIssuer + "/oauth2/keys?rfc=true", null, null));

        // create our token config options

        tokenConfigOptions = new TokenConfigOptions();
        tokenConfigOptions.setPublicKeyProvider(dataStore);
        tokenConfigOptions.setOauth2Issuers(issuerResolver.getOauth2Issuers());
        tokenConfigOptions.setJwtIDTProcessor(JwtsHelper.getJWTProcessor(jwtsResolvers, JwtsHelper.JWT_TYPE_VERIFIER));
        tokenConfigOptions.setJwtJAGProcessor(JwtsHelper.getJWTProcessor(jwtsResolvers, JwtsHelper.JWT_JAG_TYPE_VERIFIER));
    }

    void loadDPoPProofValidator() {

        if (!dpopEnabled) {
            return;
        }

        dpopProofValidator = new DPoPProofValidator(issuerResolver.getOauth2Issuers(),
                issuerResolver::getHostMappedIssuer);

        // our metadata objects are created before the issuer resolver
        // so we need to update them with the supported dpop algorithms

        final List<String> dpopAlgorithms = dpopProofValidator.getSupportedAlgorithms();
        openIDConfig.setDpop_signing_alg_values_supported(dpopAlgorithms);
        oidcPortConfig.setDpop_signing_alg_values_supported(dpopAlgorithms);
        oauthConfig.setDpop_signing_alg_values_supported(dpopAlgorithms);
    }

    void loadJsonMapper() {

        int maxNestingDepth = Integer.parseInt(System.getProperty(ZTSConsts.ZTS_PROP_JSON_MAX_NESTING_DEPTH, "1000"));
        int maxNumberLength = Integer.parseInt(System.getProperty(ZTSConsts.ZTS_PROP_JSON_MAX_NUMBER_LENGTH, "1000"));
        int maxStringLength = Integer.parseInt(System.getProperty(ZTSConsts.ZTS_PROP_JSON_MAX_STRING_LENGTH, "200000000"));

        final StreamReadConstraints streamReadConstraints = StreamReadConstraints.builder()
                .maxNestingDepth(maxNestingDepth)
                .maxNumberLength(maxNumberLength)
                .maxStringLength(maxStringLength).build();
        StreamReadConstraints.overrideDefaultStreamReadConstraints(streamReadConstraints);

        jsonMapper = new ObjectMapper();
    }

    protected void loadAthenzJWK() {

        // convert jwk update time from hours to millis

        millisBetweenAthenzJWKUpdates = 60 * 60 * 1000 * Integer.parseInt(
                System.getProperty(ZTSConsts.ZTS_PROP_JWK_UPDATE_INTERVAL_HOURS, "24"));

        jwkConfig = new AthenzJWKConfig();

        ServiceIdentity ztsService = sysAuthService(ServerCommonConsts.ZTS_SERVICE);
        ServiceIdentity zmsService = sysAuthService(ServerCommonConsts.ZMS_SERVICE);

        if (ztsService != null && zmsService != null) {
            updateAthenzJWK(ztsService, zmsService);
        }
    }

    protected ServiceIdentity sysAuthService(String serviceName) {
        DomainData domainData = dataStore.getDomainData(ZTSImpl.SYS_AUTH);
        if (domainData == null) {
            LOGGER.warn("sys.auth domain not found, cannot find service : {}", serviceName);
            return null;
        }

        String cnService = generateServiceIdentityName(ZTSImpl.SYS_AUTH, serviceName);
        ServiceIdentity serviceIdentity = lookupServiceIdentity(domainData, cnService);

        if (serviceIdentity == null) {
            LOGGER.warn("sys.auth.{} service not found", serviceName);
            return null;
        }

        return serviceIdentity;
    }

    private OpenIDConfig createOpenidIDConfigObject(final String issuer) {
        OpenIDConfig config = new OpenIDConfig();
        config.setIssuer(issuer);
        config.setJwks_uri(jwtCurveRfcSupportOnly ? issuer + "/oauth2/keys" : issuer + "/oauth2/keys?rfc=true");
        config.setAuthorization_endpoint(issuer + "/oauth2/auth");
        config.setToken_endpoint(issuer + "/oauth2/token");
        config.setSubject_types_supported(Collections.singletonList(ZTSConsts.ZTS_OPENID_SUBJECT_TYPE_PUBLIC));
        config.setResponse_types_supported(Collections.singletonList(ZTSConsts.ZTS_OPENID_RESPONSE_IT_ONLY));
        config.setId_token_signing_alg_values_supported(getSupportedSigningAlgValues());
        if (dpopProofValidator != null) {
            config.setDpop_signing_alg_values_supported(dpopProofValidator.getSupportedAlgorithms());
        }
        return config;
    }

    private void setupMetaConfigObjects() {

        openIDConfig = createOpenidIDConfigObject(ztsOpenIDIssuer);
        oidcPortConfig = createOpenidIDConfigObject(ztsOIDCPortIssuer);

        oauthConfig = new OAuthConfig();
        oauthConfig.setIssuer(ztsOpenIDIssuer);
        oauthConfig.setJwks_uri(jwtCurveRfcSupportOnly ? ztsOpenIDIssuer + "/oauth2/keys" : ztsOpenIDIssuer + "/oauth2/keys?rfc=true");
        if (introspectSupportEnabled) {
            oauthConfig.setIntrospection_endpoint(ztsOpenIDIssuer + "/oauth2/introspect");
        }
        oauthConfig.setAuthorization_endpoint(ztsOpenIDIssuer + "/oauth2/auth");
        oauthConfig.setToken_endpoint(ztsOpenIDIssuer + "/oauth2/token");
        oauthConfig.setGrant_types_supported(Collections.singletonList(OAUTH_GRANT_CREDENTIALS));
        oauthConfig.setResponse_types_supported(
                Arrays.asList(ZTSConsts.ZTS_OPENID_RESPONSE_AT_ONLY, ZTSConsts.ZTS_OPENID_RESPONSE_BOTH_IT_AT));
        oauthConfig.setToken_endpoint_auth_signing_alg_values_supported(getSupportedSigningAlgValues());
    }

    List<String> getSupportedSigningAlgValues() {

        List<String> algValues = new ArrayList<>();
        if (privateECKey != null) {
            algValues.add(privateECKey.getAlgorithm());
        }

        // if we have an rsa key, then we'll verify the value as well

        if (privateRSAKey != null && !algValues.contains(privateRSAKey.getAlgorithm())) {
            algValues.add(privateRSAKey.getAlgorithm());
        }

        // and finally original private key in case we don't have rsa/ec keys specified

        if (privateOrigKey != null && !algValues.contains(privateOrigKey.getAlgorithm())) {
            algValues.add(privateOrigKey.getAlgorithm());
        }

        return algValues;
    }

    private void setNotificationManager() {
        ZTSNotificationTaskFactory ztsNotificationTaskFactory = new ZTSNotificationTaskFactory(
                instanceCertManager,
                dataStore,
                hostnameResolver,
                userDomainPrefix,
                serverHostName,
                httpsPort,
                new NotificationConverterCommon(userAuthority));

        notificationManager = new NotificationManager(ztsNotificationTaskFactory.getNotificationTasks(),
                userAuthority, privateKeyStore, null, null);

        // Enable notifications for instanceCertManager
        instanceCertManager.enableCertStoreNotifications(notificationManager, dataStore, serverHostName);
        instanceCertManager.enableSSHStoreNotifications(notificationManager, dataStore, serverHostName);
    }

    void loadSystemProperties() {
        String propFile = System.getProperty(ServerCommonConsts.ZTS_PROP_FILE_NAME,
                getRootDir() + "/conf/zts_server/zts.properties");
        CONFIG_MANAGER.addConfigSource(ConfigProviderFile.PROVIDER_DESCRIPTION_PREFIX + propFile);
    }

    void loadSystemAuthorizationDetails() {

        // process any system authorization details

        final String authzDetailsFname = System.getProperty(ZTSConsts.ZTS_PROP_SYSTEM_AUTHZ_DETAILS_PATH);
        if (StringUtil.isEmpty(authzDetailsFname)) {
            return;
        }

        try {
            Path path = Paths.get(authzDetailsFname);
            systemAuthzDetails = JSON.fromBytes(Files.readAllBytes(path), AuthzDetailsEntityList.class);
        } catch (IOException ex) {
            LOGGER.error("Unable to read authorization details file {}", authzDetailsFname, ex);
        }

        if (systemAuthzDetails == null || systemAuthzDetails.getEntities() == null) {
            LOGGER.error("Unable to parse service authorization details file {}", authzDetailsFname);
            throw new IllegalArgumentException("Invalid authorization details file");
        }
    }

    void loadConfigurationSettings() {

        // policy bundle settings

        loadPolicyBundleSettings();

        // make sure all requests run in secure mode

        secureRequestsOnly = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_SECURE_REQUESTS_ONLY, ZTSConsts.ZTS_VALUE_TRUE));

        // retrieve the regular and status ports

        httpPort = ConfigProperties.getPortNumber(ZTSConsts.ZTS_PROP_HTTP_PORT,
                ZTSConsts.ZTS_HTTP_PORT_DEFAULT);
        httpsPort = ConfigProperties.getPortNumber(ZTSConsts.ZTS_PROP_HTTPS_PORT,
                ZTSConsts.ZTS_HTTPS_PORT_DEFAULT);
        statusPort = ConfigProperties.getPortNumber(ZTSConsts.ZTS_PROP_STATUS_PORT, 0);
        oidcPort = ConfigProperties.getPortNumber(ZTSConsts.ZTS_PROP_OIDC_PORT, 0);

        successServerStatus = new Status().setCode(ResourceException.OK).setMessage("OK");

        statusCertSigner = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_STATUS_CERT_SIGNER, "false"));

        // retrieve the preferred private key algorithms, and we're going to
        // convert them to uppercase for easier comparison

        keyAlgoForJsonWebObjects = System.getProperty(ZTSConsts.ZTS_PROP_KEY_ALGO_JSON_WEB_OBJECTS, ZTSConsts.EC).toUpperCase();
        keyAlgoForProprietaryObjects = System.getProperty(ZTSConsts.ZTS_PROP_KEY_ALGO_PROPRIETARY_OBJECTS, ZTSConsts.EC).toUpperCase();
        keyAlgoForPlugins = System.getProperty(ZTSConsts.ZTS_PROP_KEY_ALGO_PLUGINS, ZTSConsts.EC).toUpperCase();
        keyAlgoForInstanceProviders = System.getProperty(ZTSConsts.ZTS_PROP_KEY_ALGO_INSTANCE_PROVIDERS, keyAlgoForPlugins).toUpperCase();

        // check to see if we want to disable allowing clients to ask for role
        // tokens without role name thus violating the least privilege principle

        leastPrivilegePrincipal = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_LEAST_PRIVILEGE_PRINCIPLE, "false"));

        // check to see if we want to log the roles that the principal was
        // authorized for but were not part of the requested role list

        logUnrequestedRolesEnabled = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_LOG_UNREQUESTED_ROLES, "false"));

        // Default Role Token timeout is 2 hours. If the client asks for role tokens
        // with a min expiry time of 1 hour, the setting of 2 hours allows the client
        // to at least cache the tokens for 1 hour. We're going to set the ZTS client's
        // min default value to 15 mins so that we can by default cache tokens for
        // an hour and 45 minutes.

        long timeout = TimeUnit.SECONDS.convert(2, TimeUnit.HOURS);
        roleTokenDefaultTimeout = Integer.parseInt(
                System.getProperty(ZTSConsts.ZTS_PROP_ROLE_TOKEN_DEFAULT_TIMEOUT, Long.toString(timeout)));

        // Max Timeout - 30 days

        timeout = TimeUnit.SECONDS.convert(30, TimeUnit.DAYS);
        roleTokenMaxTimeout = Integer.parseInt(
                System.getProperty(ZTSConsts.ZTS_PROP_ROLE_TOKEN_MAX_TIMEOUT, Long.toString(timeout)));

        // default (1hr) and max (12hrs) id token timeouts

        timeout = TimeUnit.SECONDS.convert(12, TimeUnit.HOURS);
        idTokenMaxTimeout = Integer.parseInt(
                System.getProperty(ZTSConsts.ZTS_PROP_ID_TOKEN_MAX_TIMEOUT, Long.toString(timeout)));

        timeout = TimeUnit.SECONDS.convert(1, TimeUnit.HOURS);
        idTokenDefaultTimeout = Integer.parseInt(
                System.getProperty(ZTSConsts.ZTS_PROP_ID_TOKEN_DEFAULT_TIMEOUT, Long.toString(timeout)));

        timeout = TimeUnit.SECONDS.convert(1, TimeUnit.HOURS);
        jagTokenUserMaxTimeout = Integer.parseInt(
                System.getProperty(ZTSConsts.ZTS_PROP_JAG_TOKEN_USER_MAX_TIMEOUT, Long.toString(timeout)));

        timeout = TimeUnit.SECONDS.convert(6, TimeUnit.HOURS);
        jagTokenServiceMaxTimeout = Integer.parseInt(
                System.getProperty(ZTSConsts.ZTS_PROP_JAG_TOKEN_SERVICE_MAX_TIMEOUT, Long.toString(timeout)));

        // signedPolicyTimeout is in milliseconds but the config setting should be in seconds
        // to be consistent with other configuration properties

        timeout = TimeUnit.SECONDS.convert(7, TimeUnit.DAYS);
        signedPolicyTimeout = 1000 * Long.parseLong(
                System.getProperty(ZTSConsts.ZTS_PROP_SIGNED_POLICY_TIMEOUT, Long.toString(timeout)));

        // default token timeout for issued tokens

        timeout = TimeUnit.SECONDS.convert(1, TimeUnit.DAYS);
        svcTokenTimeout = Integer.parseInt(
                System.getProperty(ZTSConsts.ZTS_PROP_INSTANCE_NTOKEN_TIMEOUT, Long.toString(timeout)));

        // retrieve the list of our authorized proxy users

        final String authorizedProxyUserList = System.getProperty(ZTSConsts.ZTS_PROP_AUTHORIZED_PROXY_USERS);
        if (authorizedProxyUserList != null) {
            authorizedProxyUsers = new HashSet<>(Arrays.asList(authorizedProxyUserList.split(",")));
        }

        final String userCertSignerKeyIdList = System.getProperty(ZTSConsts.ZTS_PROP_USER_CERT_SIGNER_KEY_ID_LIST);
        if (userCertSignerKeyIdList != null) {
            validUserX509CertSignerKeyIds = new HashSet<>(Arrays.asList(userCertSignerKeyIdList.split(",")));
        } else {
            validUserX509CertSignerKeyIds = Collections.emptySet();
        }

        externalMemberCertAllowedDomains = parseDomainList(
                System.getProperty(ZTSConsts.ZTS_PROP_EXTERNAL_MEMBER_CERT_ALLOWED_DOMAINS));

        final String externalMemberCertSignerKeyIdList =
                System.getProperty(ZTSConsts.ZTS_PROP_EXTERNAL_MEMBER_CERT_SIGNER_KEY_ID_LIST);
        if (externalMemberCertSignerKeyIdList != null) {
            validExternalMemberX509CertSignerKeyIds = new HashSet<>(Arrays.asList(externalMemberCertSignerKeyIdList.split(",")));
        } else {
            validExternalMemberX509CertSignerKeyIds = Collections.emptySet();
        }

        final String svcCertSignerKeyIdList = System.getProperty(ZTSConsts.ZTS_PROP_SVC_CERT_SIGNER_KEY_ID_LIST);
        if (svcCertSignerKeyIdList != null) {
            validServiceX509CertSignerKeyIds = new HashSet<>(Arrays.asList(svcCertSignerKeyIdList.split(",")));
        } else {
            validServiceX509CertSignerKeyIds = Collections.emptySet();
        }

        userDomain = System.getProperty(ServerCommonConsts.PROP_USER_DOMAIN, ZTSConsts.ATHENZ_USER_DOMAIN);
        userDomainPrefix = userDomain + ".";

        userDomainAlias = System.getProperty(ZTSConsts.ZTS_PROP_USER_DOMAIN_ALIAS);
        if (userDomainAlias != null) {
            userDomainAliasPrefix = userDomainAlias + ".";
        }

        // get the list of uris that we want to allow an-authenticated access

        final String uriList = System.getProperty(ZTSConsts.ZTS_PROP_NOAUTH_URI_LIST);
        if (uriList != null) {
            authFreeUriSet = new HashSet<>();
            authFreeUriList = new ArrayList<>();
            String[] list = uriList.split(",");
            for (String uri : list) {
                if (uri.indexOf('+') != -1) {
                    authFreeUriList.add(Pattern.compile(uri));
                } else {
                    authFreeUriSet.add(uri);
                }
            }
        }

        // check to see if we need to include the complete role token flag

        includeRoleCompleteFlag = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_ROLE_COMPLETE_FLAG, ZTSConsts.ZTS_VALUE_TRUE));

        // check if we need to run in maintenance read only mode

        readOnlyMode = new DynamicConfigBoolean(CONFIG_MANAGER, ZTSConsts.ZTS_PROP_READ_ONLY_MODE, false);

        // configure if we should verify the IP address that's included
        // in the certificate request

        verifyCertRequestIP = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_CERT_REQUEST_VERIFY_IP, "false"));

        // configure if we should validate subject ou fields to match
        // provider names

        verifyCertSubjectOU = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_CERT_REQUEST_VERIFY_SUBJECT_OU, "false"));

        // x509 certificate issue reset time if configured

        x509CertRefreshResetTime = new DynamicConfigLong(CONFIG_MANAGER, ZTSConsts.ZTS_PROP_CERT_REFRESH_RESET_TIME, 0L);

        // list of valid O and OU values for any certificate request

        final String validCertSubjectOrgValueList = System.getProperty(ZTSConsts.ZTS_PROP_CERT_ALLOWED_O_VALUES);
        if (validCertSubjectOrgValueList != null) {
            validCertSubjectOrgValues = new HashSet<>(Arrays.asList(validCertSubjectOrgValueList.split("\\|")));
        }

        final String validCertSubjectOrgUnitValueList = System.getProperty(ZTSConsts.ZTS_PROP_CERT_ALLOWED_OU_VALUES);
        if (validCertSubjectOrgUnitValueList != null) {
            validCertSubjectOrgUnitValues = new HashSet<>(Arrays.asList(validCertSubjectOrgUnitValueList.split("\\|")));
        }

        // retrieve our oauth settings

        ztsOAuthIssuer = System.getProperty(ZTSConsts.ZTS_PROP_OAUTH_ISSUER, serverHostName);
        ztsOpenIDIssuer = System.getProperty(ZTSConsts.ZTS_PROP_OPENID_ISSUER, ztsOAuthIssuer);
        ztsOIDCPortIssuer = System.getProperty(ZTSConsts.ZTS_PROP_OIDC_PORT_ISSUER, ztsOpenIDIssuer);
        redirectUriSuffix = System.getProperty(ZTSConsts.ZTS_PROP_REDIRECT_URI_SUFFIX);

        // set up our health check file

        final String healthCheckPath = System.getProperty(ZTSConsts.ZTS_PROP_HEALTH_CHECK_PATH);
        if (!StringUtil.isEmpty(healthCheckPath)) {
            healthCheckFile = new File(healthCheckPath);
        }

        // get server region

        serverRegion = System.getProperty(ZTSConsts.ZTS_PROP_SERVER_REGION);

        // list of domains to be skipped when validating services for instance
        // register/refresh operations since the services in these domains are
        // dynamic - e.g. screwdriver projects

        final String skipDomains = System.getProperty(ZTSConsts.ZTS_PROP_VALIDATE_SERVICE_SKIP_DOMAINS, "");
        validateServiceSkipDomains = Arrays.asList(skipDomains.split(","));

        validateInstanceServiceIdentity = new DynamicConfigBoolean(CONFIG_MANAGER, ZTSConsts.ZTS_PROP_VALIDATE_SERVICE_IDENTITY, true);
        validateUserAuthorityPrincipals = new DynamicConfigBoolean(CONFIG_MANAGER, ZTSConsts.ZTS_PROP_VALIDATE_USER_AUTHORITY_PRINCIPALS, false);
        policyBundleEnabled = new DynamicConfigBoolean(CONFIG_MANAGER, ZTSConsts.ZTS_PROP_BUNDLE_ENABLED, false);

        // configured max length for authz details claims

        maxAuthzDetailsLength = Integer.parseInt(
                System.getProperty(ZTSConsts.ZTS_PROP_MAX_AUTHZ_DETAILS_LENGTH, "1024"));

        // if workloads store should be populated based on IPs from CSR

        enableWorkloadStore = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_WORKLOAD_ENABLE_STORE_FEATURE, "false"));

        // fetch the service cert default expiry time in minutes

        serviceCertDefaultExpiryMins = new DynamicConfigInteger(CONFIG_MANAGER,
                ZTSConsts.ZTS_PROP_SERVICE_CERT_DEFAULT_EXPIRY_MINS, 0);

        // check if introspect support is enabled

        introspectSupportEnabled = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_INTROSPECT_SUPPORT_ENABLED, "false"));

        // check if DPoP bound access tokens (RFC 9449) are enabled

        dpopEnabled = Boolean.parseBoolean(System.getProperty(ZTSConsts.ZTS_PROP_DPOP_ENABLED, "false"));

        // check if JWT curve RFC support only is enabled

        jwtCurveRfcSupportOnly = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_JWK_CURVE_RFC_SUPPORT_ONLY, "false"));

        // check if we should return jwt id tokens in the cert request token response

        instanceRegisterTokenTypeJWT = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_CERT_REQUEST_TOKEN_TYPE_JWT, "false"));

        // check if we should use the user cert provider

        userCertProvider = System.getProperty(ZTSConsts.ZTS_PROP_USER_CERT_PROVIDER);

        // external member certificates use independent provider and timeout settings

        externalMemberCertProvider = System.getProperty(ZTSConsts.ZTS_PROP_EXTERNAL_MEMBER_CERT_PROVIDER);
        loadExternalMemberCertTimeoutSettings();

        // default to false to maintain backward compatibility

        validateRoleCertDnsNames = Boolean.parseBoolean(
            System.getProperty(ZTSConsts.ZTS_PROP_VALIDATE_ROLE_CERT_DNS_NAMES, "false"));
        validateCertUriSchemes = Boolean.parseBoolean(
            System.getProperty(ZTSConsts.ZTS_PROP_VALIDATE_CERT_URI_SCHEMES, "false"));
    }

    void loadExternalMemberCertTimeoutSettings() {

        final int defaultTimeout = (int) TimeUnit.MINUTES.convert(1, TimeUnit.HOURS);

        externalMemberCertMaxTimeout = Integer.parseInt(System.getProperty(
                ZTSConsts.ZTS_PROP_EXTERNAL_MEMBER_CERT_MAX_TIMEOUT, Integer.toString(defaultTimeout)));
        if (externalMemberCertMaxTimeout <= 0) {
            LOGGER.error("Invalid external member cert max timeout: {}, using default: {}",
                    externalMemberCertMaxTimeout, defaultTimeout);
            externalMemberCertMaxTimeout = defaultTimeout;
        }

        externalMemberCertDefaultTimeout = Integer.parseInt(System.getProperty(
                ZTSConsts.ZTS_PROP_EXTERNAL_MEMBER_CERT_DEFAULT_TIMEOUT, Integer.toString(defaultTimeout)));
        if (externalMemberCertDefaultTimeout <= 0) {
            LOGGER.error("Invalid external member cert default timeout: {}, using default: {}",
                    externalMemberCertDefaultTimeout, defaultTimeout);
            externalMemberCertDefaultTimeout = defaultTimeout;
        }

        if (externalMemberCertMaxTimeout < externalMemberCertDefaultTimeout) {
            LOGGER.error("External member cert max timeout: {} is less than default timeout: {}, setting both to default",
                    externalMemberCertMaxTimeout, externalMemberCertDefaultTimeout);
            externalMemberCertMaxTimeout = externalMemberCertDefaultTimeout;
        }
    }

    Set<String> parseDomainList(final String domainList) {

        if (StringUtil.isEmpty(domainList)) {
            return Collections.emptySet();
        }

        Set<String> domains = new HashSet<>();
        for (String domain : domainList.split(",")) {
            final String trimmedDomain = domain.trim().toLowerCase(Locale.ROOT);
            if (!trimmedDomain.isEmpty()) {
                domains.add(trimmedDomain);
            }
        }
        return Collections.unmodifiableSet(domains);
    }

    static String getServerHostName() {

        String serverHostName = System.getProperty(ZTSConsts.ZTS_PROP_HOSTNAME);
        if (serverHostName == null || serverHostName.isEmpty()) {
            serverHostName = "localhost";
            try {
                InetAddress localhost = java.net.InetAddress.getLocalHost();
                serverHostName = localhost.getCanonicalHostName();
            } catch (java.net.UnknownHostException e) {
                LOGGER.info("Unable to determine local hostname: {}", e.getMessage());
            }
        }

        return serverHostName;
    }

    void setAuthorityKeyStore() {
        for (Authority authority : authorities.getAuthorities()) {
            if (authority instanceof AuthorityKeyStore) {
                ((AuthorityKeyStore) authority).setKeyStore(dataStore);
            }
        }
    }

    void loadSchemaValidator() {
        schema = ZTSSchema.instance();
        validator = new Validator(schema);
    }

    ChangeLogStore getChangeLogStore(String homeDir) {

        final String clogFactoryClass = System.getProperty(ZTSConsts.ZTS_PROP_CHANGE_LOG_STORE_FACTORY_CLASS,
                ZTSConsts.ZTS_CHANGE_LOG_STORE_FACTORY_CLASS);
        ChangeLogStoreFactory clogFactory;
        try {
            clogFactory = (ChangeLogStoreFactory) Class.forName(clogFactoryClass).getDeclaredConstructor().newInstance();
        } catch (Exception ex) {
            LOGGER.error("Invalid ChangeLogStoreFactory class: {}", clogFactoryClass, ex);
            return null;
        }

        // create our struct store

        clogFactory.setPrivateKeyStore(privateKeyStore);
        ServerPrivateKey privateKey = getServerPrivateKey(keyAlgoForPlugins);
        return clogFactory.create(homeDir, privateKey.getKey(), privateKey.getId());
    }

    void loadMetricObject() {

        // determine our metric name

        ztsMetricCounterName = System.getProperty(ZTSConsts.ZTS_PROP_METRIC_NAME, "zts_api");
        ztsMetricLatencyName = ztsMetricCounterName + "_latency";

        final String metricFactoryClass = System.getProperty(ZTSConsts.ZTS_PROP_METRIC_FACTORY_CLASS,
                ServerCommonConsts.METRIC_DEFAULT_FACTORY_CLASS);

        MetricFactory metricFactory;
        try {
            metricFactory = (MetricFactory) Class.forName(metricFactoryClass).getDeclaredConstructor().newInstance();
        } catch (Exception ex) {
            LOGGER.error("Invalid MetricFactory class: {}", metricFactoryClass, ex);
            throw new IllegalArgumentException("Invalid metric class");
        }

        // create our metric and increment our startup count

        metric = metricFactory.create();
        metric.increment("zts_startup");
    }

    void loadHostnameResolver() {

        final String resolverFactoryClass = System.getProperty(ZTSConsts.ZTS_PROP_HOSTNAME_RESOLVER_FACTORY_CLASS);
        if (resolverFactoryClass == null) {
            return;
        }

        HostnameResolverFactory resolverFactory;
        try {
            resolverFactory = (HostnameResolverFactory) Class.forName(resolverFactoryClass).getDeclaredConstructor().newInstance();
        } catch (Exception ex) {
            LOGGER.error("Invalid HostnameResolverFactory class: {}", resolverFactoryClass, ex);
            throw new IllegalArgumentException("Invalid HostnameResolverFactory class");
        }

        // create our hostname resolver

        hostnameResolver = resolverFactory.create();
    }

    void loadSelfIdentityManager() {

        final String storeFactoryClass = System.getProperty(ZTSConsts.ZTS_PROP_SELF_IDENTITY_STORE_FACTORY_CLASS);
        if (StringUtil.isEmpty(storeFactoryClass)) {
            return;
        }

        SelfIdentityStoreFactory storeFactory;
        try {
            storeFactory = (SelfIdentityStoreFactory) Class.forName(storeFactoryClass)
                    .getDeclaredConstructor().newInstance();
        } catch (Exception ex) {
            LOGGER.error("Invalid SelfIdentityStoreFactory class: {}", storeFactoryClass, ex);
            throw new IllegalArgumentException("Invalid SelfIdentityStoreFactory class");
        }

        // if we can't issue our own identity then the cert signer is not
        // functional, so we're not going to start the server

        try {
            selfIdentityManager = new SelfIdentityManager(storeFactory.create(),
                    this::generateServiceX509Certificate, metric);
            selfIdentityManager.start();
        } catch (ServerResourceException ex) {
            LOGGER.error("Unable to initialize self identity", ex);
            throw new ResourceException(ResourceException.INTERNAL_SERVER_ERROR,
                    "Unable to initialize self identity: " + ex.getMessage());
        }
    }

    Identity generateServiceX509Certificate(final String domainName, final String serviceName,
            final String csr, int expiryMins) throws ServerResourceException {

        // the service must be registered, unless the validation is disabled,
        // same as for instance identity certificates

        final DomainData domainData = dataStore.getDomainData(domainName);
        if (domainData == null) {
            throw new ServerResourceException(ServerResourceException.NOT_FOUND, "Domain not found: " + domainName);
        }
        try {
            validateInstanceServiceIdentity(domainData, ResourceUtils.serviceResourceName(domainName, serviceName),
                    "selfidentity");
        } catch (ResourceException ex) {
            throw new ServerResourceException(ex.getCode(), ex.getMessage());
        }

        // run the same csr checks as for service certificate requests
        // except the ones that depend on a caller (public key, ip address)

        X509ServiceCertRequest certReq;
        try {
            certReq = new X509ServiceCertRequest(csr, spiffeUriManager, certificateDataValidator);
        } catch (CryptoException ex) {
            throw new ServerResourceException(ServerResourceException.BAD_REQUEST,
                    "Unable to parse PKCS10 certificate request: " + ex.getMessage());
        }

        final String csrError = validateServiceCertRequest(certReq, domainName, serviceName, null);
        if (csrError != null) {
            throw new ServerResourceException(ServerResourceException.BAD_REQUEST, "Invalid CSR - " + csrError);
        }

        // determine the expiry time and signer key id the same way as
        // for service identity certificates

        final int certExpiryTime = getServiceCertRequestExpiryTime(0, expiryMins,
                domainData.getServiceCertExpiryMins());
        final String signerKeyId = getPrincipalDomainSignerKeyId(null, domainName, serviceName, null, true);

        Identity identity = ZTSUtils.generateIdentity(instanceCertManager, null, null, csr,
                ResourceUtils.serviceResourceName(domainName, serviceName), InstanceProvider.ZTS_CERT_USAGE_CLIENT,
                certExpiryTime, signerKeyId);
        if (identity == null) {
            throw new ServerResourceException(ServerResourceException.INTERNAL_SERVER_ERROR,
                    "Unable to generate certificate");
        }
        identity.setCaCertBundle(instanceCertManager.getX509CertificateSigner(null, signerKeyId));

        // log our certificate with the loopback address since the request is
        // generated by the server itself and our hostname as the instance id

        instanceCertManager.logX509Cert(null, InetAddress.getLoopbackAddress().getHostAddress(),
                ZTSConsts.ZTS_SERVICE, serverHostName, Crypto.loadX509Certificate(identity.getCertificate()));

        return identity;
    }

    /**
     * Validate the self identity certificate request with the same checks as
     * the service certificate requests except the ones that depend on a caller
     * (public key and ip address): common name and dns names, Subject O/OU
     * fields and the spiffe uri.
     * @return the validation error message or null if the request is valid
     */
    String validateServiceCertRequest(X509ServiceCertRequest certReq, final String domainName,
            final String serviceName, final String namespace) {

        if (!ZTSUtils.verifyCertificateRequest(certReq.getCertReq(), domainName, serviceName)) {
            return "data mismatch";
        }
        if (!certReq.validateSubjectOField(validCertSubjectOrgValues)) {
            return "invalid Subject O field";
        }
        if (verifyCertSubjectOU && !certReq.validateSubjectOUField(null, null, validCertSubjectOrgUnitValues)) {
            return "invalid Subject OU field";
        }
        if (!certReq.validateSpiffeURI(domainName, serviceName, namespace)) {
            return "spiffe uri mismatch";
        }
        return null;
    }

    void loadServicePrivateKey() {

        final String pkeyFactoryClass = System.getProperty(ZTSConsts.ZTS_PROP_PRIVATE_KEY_STORE_FACTORY_CLASS,
                ZTSConsts.ZTS_PKEY_STORE_FACTORY_CLASS);
        PrivateKeyStoreFactory pkeyFactory;
        try {
            pkeyFactory = (PrivateKeyStoreFactory) Class.forName(pkeyFactoryClass).getDeclaredConstructor().newInstance();
        } catch (Exception ex) {
            LOGGER.error("Invalid PrivateKeyStoreFactory class: {}", pkeyFactoryClass, ex);
            throw new IllegalArgumentException("Invalid private key store");
        }

        // extract the private key for our service - we're going to ask for our algorithm
        // specific keys and then if neither one is provided our generic one.

        privateKeyStore = pkeyFactory.create();

        privateECKey = privateKeyStore.getPrivateKey(ZTSConsts.ZTS_SERVICE, serverHostName,
                serverRegion, ZTSConsts.EC);

        privateRSAKey = privateKeyStore.getPrivateKey(ZTSConsts.ZTS_SERVICE, serverHostName,
                serverRegion, ZTSConsts.RSA);

        // if we don't have ec and rsa specific keys specified then we're going to fall
        // back and use the old private key api and use that for our private key
        // if both ec and rsa keys are provided, we use the ec key as preferred
        // when signing policy files

        if (privateECKey == null && privateRSAKey == null) {
            privateOrigKey = privateKeyStore.getPrivateKey(ZTSConsts.ZTS_SERVICE, serverHostName, serverRegion, null);
        }

        // load our service encryption key if configured

        loadServiceEncryptionKey();
    }

    void loadServiceEncryptionKey() {

        // fetch our service credentials encryption key if one is configured. at a minimum
        // the key name must be configured and the keygroup can be empty

        final String svcCredsKeyGroup = System.getProperty(ZTSConsts.ZTS_PROP_SVC_CREDS_KEY_GROUP, "");
        final String svcCredsKeyName = System.getProperty(ZTSConsts.ZTS_PROP_SVC_CREDS_KEY_NAME, "");

        if (StringUtil.isEmpty(svcCredsKeyName)) {
            LOGGER.info("Service credentials key name not configured");
        } else {
            try {
                final char[] serviceCredsSecret = privateKeyStore.getSecret(ZTSConsts.ZTS_SERVICE,
                        svcCredsKeyGroup, svcCredsKeyName);
                if (serviceCredsSecret != null) {
                    if (serviceCredsSecret.length < 32) {
                        LOGGER.error("Service credentials encryption key must be at least 32 characters");
                    } else {
                        serviceCredsEncryptionKey = Crypto.generateAESSecretKey(serviceCredsSecret, 32);
                    }
                }
            } catch (Exception ex) {
                LOGGER.error("Unable to generate service credentials encryption key: {}/{}", svcCredsKeyGroup,
                        svcCredsKeyName, ex);
            }
        }

        // fetch our algorithm for encrypting service credentials

        serviceCredsEncryptionAlgorithm = System.getProperty(ZTSConsts.ZTS_PROP_SVC_CREDS_ENCRYPTION_ALGORITHM,
                Crypto.AES_GCM_ENC_ALGO);
    }

    void loadAuthorities() {

        // get our authorities

        final String authListConfig = System.getProperty(ZTSConsts.ZTS_PROP_AUTHORITY_CLASSES,
                ZTSConsts.ZTS_PRINCIPAL_AUTHORITY_CLASS);
        final String userAuthorityClass = System.getProperty(ZTSConsts.ZTS_PROP_USER_AUTHORITY_CLASS);

        authorities = new AuthorityList();

        String[] authorityList = authListConfig.split(",");
        for (String authorityClass : authorityList) {
            Authority authority = getAuthority(authorityClass);
            if (authority == null) {
                throw new IllegalArgumentException("Invalid authority");
            }
            if (authorityClass.equals(userAuthorityClass)) {
                userAuthority = authority;
            }
            authority.initialize();
            authorities.add(authority);
        }
    }

    void loadAuditLogger() {

        final String auditFactoryClass = System.getProperty(ZTSConsts.ZTS_PROP_AUDIT_LOGGER_FACTORY_CLASS,
                ZTSConsts.ZTS_AUDIT_LOGGER_FACTORY_CLASS);
        AuditLoggerFactory auditLogFactory;

        try {
            auditLogFactory = (AuditLoggerFactory) Class.forName(auditFactoryClass).getDeclaredConstructor().newInstance();
        } catch (Exception ex) {
            LOGGER.error("Invalid AuditLoggerFactory class: {}", auditFactoryClass, ex);
            throw new IllegalArgumentException("Invalid audit logger class");
        }

        // create our audit logger

        auditLogger = auditLogFactory.create();
    }

    void loadStatusChecker() {
        final String statusCheckerFactoryClass = System.getProperty(ZTSConsts.ZTS_PROP_STATUS_CHECKER_FACTORY_CLASS);
        StatusCheckerFactory statusCheckerFactory;

        if (statusCheckerFactoryClass != null && !statusCheckerFactoryClass.isEmpty()) {

            try {
                statusCheckerFactory = (StatusCheckerFactory) Class.forName(statusCheckerFactoryClass).getDeclaredConstructor().newInstance();

                // create our status checker

                statusChecker = statusCheckerFactory.create();
            } catch (Exception ex) {
                LOGGER.error("Invalid StatusCheckerFactory class: {}", statusCheckerFactoryClass, ex);
                throw new IllegalArgumentException("Invalid status checker factory class");
            }
        }
    }

    void loadCertificateDataValidator() {

        final String certDataValidatorFactoryClass = System.getProperty(ZTSConsts.ZTS_PROP_CERT_DATA_VALIDATOR_FACTORY_CLASS);
        if (StringUtil.isEmpty(certDataValidatorFactoryClass)) {
            return;
        }

        CertificateDataValidatorFactory certDataValidatorFactory;
        try {
            certDataValidatorFactory = (CertificateDataValidatorFactory) Class.forName(certDataValidatorFactoryClass)
                    .getDeclaredConstructor().newInstance();

            // create our certificate data validator

            certificateDataValidator = certDataValidatorFactory.create();
        } catch (Exception ex) {
            LOGGER.error("Invalid CertificateDataValidatorFactory class: {}", certDataValidatorFactoryClass, ex);
            throw new IllegalArgumentException("Invalid certificate data validator factory class");
        }
    }

    void loadX509CertEmailValidator() {

        final String certEmailValidatorFactoryClass = System.getProperty(
                ZTSConsts.ZTS_PROP_CERT_EMAIL_VALIDATOR_FACTORY_CLASS,
                ZTSConsts.ZTS_CERT_EMAIL_VALIDATOR_FACTORY_CLASS_DEFAULT);

        X509CertEmailValidatorFactory certEmailValidatorFactory;
        try {
            certEmailValidatorFactory = (X509CertEmailValidatorFactory) Class.forName(certEmailValidatorFactoryClass)
                    .getDeclaredConstructor().newInstance();

            // create our certificate email validator

            certEmailValidator = certEmailValidatorFactory.create();
        } catch (Exception ex) {
            LOGGER.error("Invalid X509CertEmailValidatorFactory class: {}", certEmailValidatorFactoryClass, ex);
            throw new IllegalArgumentException("Invalid certificate email validator factory class");
        }
    }

    ServiceIdentity generateZTSServiceIdentity(com.yahoo.athenz.zms.ServiceIdentity zmsService) {

        // zms and zts are using the same definition for service identities but
        // due to RDL generated code they have different classes. So we're going
        // convert our ZMS Service object into a struct and then back to ZTS object

        ServiceIdentity ztsService = new ServiceIdentity()
                .setName(zmsService.getName())
                .setExecutable(zmsService.getExecutable())
                .setGroup(zmsService.getGroup())
                .setHosts(zmsService.getHosts())
                .setModified(zmsService.getModified())
                .setProviderEndpoint(zmsService.getProviderEndpoint())
                .setUser(zmsService.getUser());
        List<com.yahoo.athenz.zms.PublicKeyEntry> zmsPublicKeys = zmsService.getPublicKeys();
        if (zmsPublicKeys != null) {
            ArrayList<PublicKeyEntry> ztsPublicKeys = new ArrayList<>();
            for (com.yahoo.athenz.zms.PublicKeyEntry zmsPublicKey : zmsPublicKeys) {
                PublicKeyEntry ztsPublicKey = new PublicKeyEntry()
                        .setId(zmsPublicKey.getId())
                        .setKey(zmsPublicKey.getKey());
                ztsPublicKeys.add(ztsPublicKey);
            }
            ztsService.setPublicKeys(ztsPublicKeys);
        }

        return ztsService;
    }

    String generateServiceIdentityName(String domain, String service) {
        return domain + "." + service;
    }

    ServiceIdentity lookupServiceIdentity(DomainData domainData, final String serviceName) {

        com.yahoo.athenz.zms.ServiceIdentity service = lookupZMSServiceIdentity(domainData, serviceName);
        if (service == null) {
            return null;
        }

        return generateZTSServiceIdentity(service);
    }

    com.yahoo.athenz.zms.ServiceIdentity lookupZMSServiceIdentity(DomainData domainData, final String serviceName) {

        List<com.yahoo.athenz.zms.ServiceIdentity> services = domainData.getServices();
        if (services == null) {
            return null;
        }

        for (com.yahoo.athenz.zms.ServiceIdentity service : services) {
            if (service.getName().equalsIgnoreCase(serviceName)) {
                return service;
            }
        }

        return null;
    }

    protected AthenzJWKConfig getAthenzJWKConfig(ResourceContext ctx) {
        validateAthenzJwkIsUpdated(ctx);
        return jwkConfig;
    }

    protected void validateAthenzJwkIsUpdated(ResourceContext ctx) {

        if ((lastAthenzJWKUpdateTime == 0) || (lastAthenzJWKUpdateTime + millisBetweenAthenzJWKUpdates < System.currentTimeMillis())) {
            synchronized (updateJWKMutex) {
                if (lastAthenzJWKUpdateTime == 0 || (lastAthenzJWKUpdateTime + millisBetweenAthenzJWKUpdates < System.currentTimeMillis())) {
                    final ServiceIdentity ztsService = getServiceIdentity(ctx, ServerCommonConsts.ATHENZ_SYS_DOMAIN,
                            ServerCommonConsts.ZTS_SERVICE);
                    final ServiceIdentity zmsService = getServiceIdentity(ctx, ServerCommonConsts.ATHENZ_SYS_DOMAIN,
                            ServerCommonConsts.ZMS_SERVICE);

                    if (hasNewJWKConfig(zmsService.getModified(), ztsService.getModified())) {
                        updateAthenzJWK(ztsService, zmsService);
                    }
                }
            }
        }
    }

    private void updateAthenzJWK(ServiceIdentity ztsService, ServiceIdentity zmsService) {
        List<PublicKeyEntry> ztsPublicKeys = ztsService.getPublicKeys();
        List<PublicKeyEntry> zmsPublicKeys = zmsService.getPublicKeys();

        if (ztsPublicKeys == null || zmsPublicKeys == null) {
            LOGGER.error("ZMS or ZTS public keys are null! cannot build Athenz JWK config file. ZMS: {}, ZTS: {}", zmsPublicKeys, ztsPublicKeys);
            return;
        }

        final List<JWK> ztsJWKList = getJWKList(ztsPublicKeys);
        final List<JWK> zmsJWKList = getJWKList(zmsPublicKeys);

        if (ztsJWKList == null || zmsJWKList == null) {
            LOGGER.error("ZMS or ZTS JWK List is null, cannot build Athenz JWK config file. ZMS: {}, ZTS: {}", zmsJWKList, ztsJWKList);
            return;
        }

        long now = System.currentTimeMillis();
        Timestamp nowTs = Timestamp.fromMillis(now);
        jwkConfig = new AthenzJWKConfig()
                .setZts(new JWKList().setKeys(ztsJWKList))
                .setZms(new JWKList().setKeys(zmsJWKList))
                .setModified(nowTs);
        lastAthenzJWKUpdateTime = now;

        LOGGER.info("Athenz JWK updated. modify time: {}", nowTs);
    }

    protected boolean hasNewJWKConfig(Timestamp zmsModified, Timestamp ztsModified) {
        if (zmsModified == null || ztsModified == null) {
            LOGGER.warn("zms or zts service identities has no modification time, cannot build Athenz jwk config. zms: {}, zts: {}", zmsModified, ztsModified);
            return false;
        }

        Timestamp lastConfigModification = jwkConfig.getModified();

        if (lastConfigModification == null) {
            return true;
        }

        return (zmsModified.millis() > lastConfigModification.millis() || ztsModified.millis() > lastConfigModification.millis());
    }

    private List<JWK> getJWKList(List<PublicKeyEntry> pubKeys) {
        final List<JWK> jwkList = new ArrayList<>();
        for (PublicKeyEntry publicKey : pubKeys) {
            final String id = publicKey.getId();
            final String key = publicKey.getKey();
            if (key == null || id == null) {
                LOGGER.error("Missing required zts public key attributes: {}/{}", id, key);
                continue;
            }
            final JWK jwk = dataStore.getJWK(key, id, true);
            if (jwk != null) {
                jwkList.add(jwk);
            }
        }
        if (jwkList.isEmpty()) {
            LOGGER.error("No valid public keys");
            return null;
        }
        return jwkList;
    }

    // ----------------- the ServiceIdentity interface

    public ServiceIdentity getServiceIdentity(ResourceContext ctx, String domainName, String serviceName) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(serviceName, TYPE_SIMPLE_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);
        serviceName = serviceName.toLowerCase();

        DomainData domainData = dataStore.getDomainData(domainName);
        if (domainData == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("Domain not found: '" + domainName + "'", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // update our metric with dimension. we're moving the metric here
        // after the domain name has been confirmed as valid since with
        // dimensions we get stuck with persistent indexes so we only want
        // to create them for valid domain names

        String cnService = generateServiceIdentityName(domainName, serviceName);
        ServiceIdentity ztsService = lookupServiceIdentity(domainData, cnService);

        if (ztsService == null) {
            throw notFoundError("Service not found: '" + cnService + "'", caller, domainName, principalDomain);
        }

        return ztsService;
    }

    public PublicKeyEntry getPublicKeyEntry(ResourceContext ctx, String domainName,
                                            String serviceName, String keyId) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(serviceName, TYPE_SIMPLE_NAME, principalDomain, caller);

        if (keyId == null) {
            throw requestError("Invalid Public Key Id specified", caller, domainName, principalDomain);
        }

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case (e.g. domain, role,
        // policy, service, etc name)

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);
        serviceName = serviceName.toLowerCase();
        keyId = keyId.toLowerCase();

        String publicKey = dataStore.getPublicKey(domainName, serviceName, keyId);
        if (publicKey == null) {
            throw notFoundError("Public Key not found", caller, domainName, principalDomain);
        }

        return new PublicKeyEntry().setId(keyId)
                .setKey(Crypto.ybase64(publicKey.getBytes(StandardCharsets.UTF_8)));
    }

    public ServiceIdentityList getServiceIdentityList(ResourceContext ctx, String domainName) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);

        DomainData domainData = dataStore.getDomainData(domainName);
        if (domainData == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("Domain not found: '" + domainName + "'", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        return generateServiceIdentityList(domainName, domainData.getServices());
    }

    ServiceIdentityList generateServiceIdentityList(final String domainName, List<com.yahoo.athenz.zms.ServiceIdentity> services) {

        ServiceIdentityList result = new ServiceIdentityList();
        if (services != null) {

            List<String> names = new ArrayList<>();
            final String prefix = domainName + ".";

            for (com.yahoo.athenz.zms.ServiceIdentity service : services) {

                final String fullName = service.getName();
                if (fullName.startsWith(prefix)) {
                    names.add(fullName.substring(prefix.length()));
                }
            }
            result.setNames(names);
        }
        return result;
    }

    public HostServices getHostServices(ResourceContext ctx, String host) {

        final String caller = ctx.getApiName();

        final String principalDomain = logPrincipalAndGetDomain(ctx);
        validateRequest(ctx.request(), principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        host = host.toLowerCase();
        return dataStore.getHostServices(host);
    }

    List<Policy> getPolicyList(DomainData domainData, Map<String, String> policyVersions) {

        ArrayList<Policy> ztsPolicies = new ArrayList<>();

        com.yahoo.athenz.zms.SignedPolicies signedPolicies = domainData.getPolicies();
        if (signedPolicies == null) {
            return ztsPolicies;
        }

        com.yahoo.athenz.zms.DomainPolicies domainPolicies = signedPolicies.getContents();
        if (domainPolicies == null) {
            return ztsPolicies;
        }

        List<com.yahoo.athenz.zms.Policy> zmsPolicies = domainPolicies.getPolicies();
        if (zmsPolicies == null) {
            return ztsPolicies;
        }

        for (com.yahoo.athenz.zms.Policy zmsPolicy : zmsPolicies) {

            // ignore any inactive/multi-version policies if we're only
            // asked for active policies

            if (policyVersions == null) {
                if (zmsPolicy.getActive() == Boolean.FALSE) {
                    continue;
                }
            } else {
                if (!policyVersionMatch(zmsPolicy, policyVersions)) {
                    continue;
                }
            }

            ztsPolicies.add(copyZMSPolicyObject(zmsPolicy, policyVersions != null));
        }

        return ztsPolicies;
    }

    boolean policyVersionMatch(com.yahoo.athenz.zms.Policy zmsPolicy, Map<String, String> requestedPolicyVersions) {

        // first check if we're asked for a specific version of the policy
        // if no there is no version specified then we must only return
        // the active version of the policy

        final String version = requestedPolicyVersions.get(zmsPolicy.getName());
        if (StringUtil.isEmpty(version)) {
            return zmsPolicy.getActive() != Boolean.FALSE;
        }

        return version.equals(zmsPolicy.getVersion());
    }

    Policy copyZMSPolicyObject(com.yahoo.athenz.zms.Policy zmsPolicy, boolean includeAllAttributes) {
        Policy ztsPolicy = new Policy()
                .setModified(zmsPolicy.getModified())
                .setName(zmsPolicy.getName());
        if (includeAllAttributes) {
            ztsPolicy.setActive(zmsPolicy.getActive())
                    .setCaseSensitive(zmsPolicy.getCaseSensitive())
                    .setVersion(zmsPolicy.getVersion());
        }

        List<com.yahoo.athenz.zms.Assertion> zmsAssertions = zmsPolicy.getAssertions();
        if (zmsAssertions != null) {
            ArrayList<Assertion> ztsAssertions = new ArrayList<>();
            for (com.yahoo.athenz.zms.Assertion zmsAssertion : zmsAssertions) {
                Assertion ztsAssertion = new Assertion()
                        .setAction(zmsAssertion.getAction())
                        .setResource(zmsAssertion.getResource())
                        .setRole(zmsAssertion.getRole())
                        .setEffect(getAssertionEffect(zmsAssertion.getEffect()));
                if (includeAllAttributes) {
                    ztsAssertion.setCaseSensitive(zmsAssertion.getCaseSensitive())
                            .setId(zmsAssertion.getId());
                }
                ztsAssertions.add(ztsAssertion);
            }
            ztsPolicy.setAssertions(ztsAssertions);
        }
        return ztsPolicy;
    }

    AssertionEffect getAssertionEffect(com.yahoo.athenz.zms.AssertionEffect effect) {
        if (effect == com.yahoo.athenz.zms.AssertionEffect.DENY) {
            return AssertionEffect.DENY;
        } else {
            return AssertionEffect.ALLOW;
        }
    }

    @Override
    public Response postSignedPolicyRequest(ResourceContext ctx, String domainName, SignedPolicyRequest signedPolicyRequest, String matchingTag) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(signedPolicyRequest, TYPE_SIGNED_POLICY_REQUEST, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);

        DomainData domainData = dataStore.getDomainData(domainName);
        if (domainData == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("Domain not found: '" + domainName + "'", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        Timestamp modified = domainData.getModified();
        EntityTag eTag = new EntityTag(modified.toString());
        final String tag = ENTITY_TAG_HEADER_DELEGATE.toString(eTag);

        // Set timestamp for domain rather than youngest policy.
        // Since a policy could have been deleted, and can only be detected
        // via the domain modified timestamp.

        if (matchingTag != null && matchingTag.equals(tag)) {
            return Response.status(ResourceException.NOT_MODIFIED).header("ETag", tag).build();
        }

        // generate our list of policy version requests. in this method
        // we make sure our policy name are complete (include domain prefix)
        // and all are lowercase

        Map<String, String> policyVersions = generatePolicyVersions(domainName, signedPolicyRequest);

        // first get our PolicyData object

        PolicyData policyData = new PolicyData()
                .setDomain(domainName)
                .setPolicies(getPolicyList(domainData, policyVersions));

        // then get the signed policy data

        Timestamp expires = Timestamp.fromMillis(System.currentTimeMillis() + signedPolicyTimeout);

        SignedPolicyData signedPolicyData = new SignedPolicyData()
                .setPolicyData(policyData)
                .setExpires(expires)
                .setModified(modified)
                .setZmsKeyId("")
                .setZmsSignature("");

        JWSPolicyData jwsPolicyData = signJwsPolicyData(signedPolicyData, signedPolicyRequest.getSignatureP1363Format());
        if (jwsPolicyData == null) {
            return Response.status(ResourceException.INTERNAL_SERVER_ERROR).build();
        } else {
            return Response.status(ResourceException.OK).entity(jwsPolicyData).header("ETag", tag).build();
        }
    }

    Map<String, String> generatePolicyVersions(final String domainName, SignedPolicyRequest signedPolicyRequest) {

        if (signedPolicyRequest == null) {
            return Collections.emptyMap();
        }

        Map<String, String> requestPolicyVersions = signedPolicyRequest.getPolicyVersions();
        if (requestPolicyVersions == null || requestPolicyVersions.isEmpty()) {
            return Collections.emptyMap();
        }

        Map<String, String> policyVersions = new HashMap<>();
        final String domainPrefix = domainName + AuthorityConsts.POLICY_SEP;
        for (Map.Entry<String, String> entry : requestPolicyVersions.entrySet()) {
            final String policyName = entry.getKey().toLowerCase();
            if (policyName.startsWith(domainPrefix)) {
                policyVersions.put(policyName, entry.getValue().toLowerCase());
            } else {
                policyVersions.put(domainPrefix + policyName, entry.getValue().toLowerCase());
            }
        }

        return policyVersions;
    }

    JWSPolicyData signJwsPolicyData(SignedPolicyData signedPolicyData, boolean signatureP1363Format) {

        // https://tools.ietf.org/html/rfc7515#section-7.2.2
        // first generate the json output of our object

        JWSPolicyData jwsPolicyData = null;
        try {
            // spec requires base64 url encoder without any padding

            final Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();

            // generate our domain data payload and encode it

            final byte[] jsonPolicyData = jsonMapper.writeValueAsBytes(signedPolicyData);
            final byte[] encodedPolicyData = encoder.encode(jsonPolicyData);

            // generate our protected header - just includes the key id + algorithm

            ServerPrivateKey privateKey = getServerPrivateKey(keyAlgoForJsonWebObjects);
            final String protectedHeader = "{\"kid\":\"" + privateKey.getId() + "\",\"alg\":\"" + privateKey.getAlgorithm() + "\"}";
            final byte[] encodedProtectedHeader = encoder.encode(protectedHeader.getBytes(StandardCharsets.UTF_8));

            // combine protectedHeader . payload and sign the result

            byte[] signature = Crypto.sign(Bytes.concat(encodedProtectedHeader, PERIOD, encodedPolicyData),
                    privateKey.getKey(), Crypto.SHA256);
            if (signatureP1363Format && Crypto.ES256.equals(privateKey.getAlgorithm())) {
                signature = Crypto.convertSignatureFromDERToP1363Format(signature, Crypto.SHA256);
            }
            final byte[] encodedSignature = encoder.encode(signature);

            // our header contains a single entry with the kid

            final Map<String, String> headerMap = new HashMap<>();
            headerMap.put("kid", privateKey.getId());

            jwsPolicyData = new JWSPolicyData()
                    .setHeader(headerMap)
                    .setPayload(new String(encodedPolicyData))
                    .setProtectedHeader(new String(encodedProtectedHeader))
                    .setSignature(new String(encodedSignature));

        } catch (Exception ex) {
            LOGGER.error("Unable to generate signed policy data object", ex);
        }

        return jwsPolicyData;
    }

    @Override
    public Response getDomainSignedPolicyData(ResourceContext ctx, String domainName, String matchingTag) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);

        DomainData domainData = dataStore.getDomainData(domainName);
        if (domainData == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("Domain not found: '" + domainName + "'", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        Timestamp modified = domainData.getModified();
        EntityTag eTag = new EntityTag(modified.toString());
        final String tag = ENTITY_TAG_HEADER_DELEGATE.toString(eTag);

        // Set timestamp for domain rather than youngest policy.
        // Since a policy could have been deleted, and can only be detected
        // via the domain modified timestamp.

        if (matchingTag != null && matchingTag.equals(tag)) {
            return Response.status(ResourceException.NOT_MODIFIED).header("ETag", tag).build();
        }

        // first get our PolicyData object

        PolicyData policyData = new PolicyData()
                .setDomain(domainName)
                .setPolicies(getPolicyList(domainData, null));

        // then get the signed policy data

        Timestamp expires = Timestamp.fromMillis(System.currentTimeMillis() + signedPolicyTimeout);

        SignedPolicyData signedPolicyData = new SignedPolicyData()
                .setPolicyData(policyData)
                .setExpires(expires)
                .setModified(modified)
                .setZmsKeyId(domainData.getPolicies().getKeyId())
                .setZmsSignature(domainData.getPolicies().getSignature());

        ServerPrivateKey privateKey = getServerPrivateKey(keyAlgoForProprietaryObjects);
        String signature = Crypto.sign(SignUtils.asCanonicalString(signedPolicyData), privateKey.getKey());
        DomainSignedPolicyData result = new DomainSignedPolicyData()
                .setSignedPolicyData(signedPolicyData)
                .setSignature(signature)
                .setKeyId(privateKey.getId());

        return Response.status(ResourceException.OK).entity(result).header("ETag", tag).build();
    }

    // Policy Bundle APIs

    final PolicyBundleArchiveBuilder policyBundleArchiveBuilder = new PolicyBundleArchiveBuilder();
    Cache<String, byte[]> policyBundleArchiveCache;
    boolean policyBundleSigningEnabled = true;
    boolean policyBundleIncludeJwks = false;

    void loadPolicyBundleSettings() {
        policyBundleArchiveCache = CacheBuilder.newBuilder()
                .maximumSize(Long.parseLong(System.getProperty(ZTSConsts.ZTS_PROP_BUNDLE_CACHE_SIZE, "1000"))).build();
        policyBundleSigningEnabled = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_BUNDLE_SIGNING_ENABLED, "true"));
        policyBundleIncludeJwks = Boolean.parseBoolean(
                System.getProperty(ZTSConsts.ZTS_PROP_BUNDLE_INCLUDE_JWKS, "false"));
    }

    boolean isPolicyBundleAccessAllowed(Principal principal, final String domainName, final String bundleName) {

        // the principal must be authorized for the GetBundle action on
        // the bundle resource - domain:bundle.{bundleName}

        if (principal == null) {
            return false;
        }
        final String resource = domainName + ServerCommonConsts.BUNDLE_SEP + bundleName;
        return authorizer.access(ZTSConsts.ZTS_ACTION_GET_BUNDLE, resource, principal, null);
    }

    DataCache getPolicyBundleDomainCache(ResourceContext ctx, String domainName, final String caller,
            final String principalDomain) {

        DataCache dataCache = dataStore.getDataCache(domainName);
        if (dataCache == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("Domain not found: '" + domainName + "'", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }
        return dataCache;
    }

    PolicyBundle getAuthorizedPolicyBundle(ResourceContext ctx, DataCache dataCache, final String domainName,
            final String bundleName, final String caller, final String principalDomain) {

        PolicyBundle bundle = dataCache.getPolicyBundle(bundleName);
        if (bundle == null) {
            throw notFoundError("Bundle not found: '" + domainName + ":bundle." + bundleName + "'",
                    caller, domainName, principalDomain);
        }
        if (!isPolicyBundleAccessAllowed(((RsrcCtxWrapper) ctx).principal(), domainName, bundleName)) {
            throw forbiddenError("Principal is not authorized to fetch bundle: " + bundleName,
                    caller, domainName, principalDomain);
        }
        return bundle;
    }

    String getPolicyBundleTag(PolicyBundle bundle, ServerPrivateKey signingKey, final String jwksData) {

        // the archive depends not only on the bundle but also on the signing
        // key and the included jwks so the tag must change when those do

        final String keyId = signingKey == null ? "" : signingKey.getId();
        String revision = PolicyBundleArchiveBuilder.getRevision(bundle) + ":" + keyId;
        if (jwksData != null) {
            try {
                revision += ":" + new SignatureHasher(SignatureHasher.Algorithm.SHA256).hashFileHex(jwksData);
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        }
        return ENTITY_TAG_HEADER_DELEGATE.toString(new EntityTag(revision));
    }

    @Override
    public Response getPolicyBundle(ResourceContext ctx, String domainName, String bundleName, String matchingTag) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);

        if (!policyBundleEnabled.get()) {
            throw requestError("Policy bundle support is not enabled", caller, domainName, principalDomain);
        }

        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(bundleName, TYPE_ENTITY_NAME, principalDomain, caller);

        domainName = domainName.toLowerCase();
        bundleName = bundleName.toLowerCase();
        setRequestDomain(ctx, domainName);

        DataCache dataCache = getPolicyBundleDomainCache(ctx, domainName, caller, principalDomain);
        PolicyBundle bundle = getAuthorizedPolicyBundle(ctx, dataCache, domainName, bundleName, caller, principalDomain);

        ServerPrivateKey signingKey = policyBundleSigningEnabled ? getServerPrivateKey(keyAlgoForJsonWebObjects) : null;

        String jwksData = null;
        if (policyBundleIncludeJwks) {
            try {
                final JWKList jwkList = dataStore.getZtsJWKList(Boolean.TRUE);
                jwksData = jwkList != null ? jsonMapper.writeValueAsString(jwkList) : null;
            } catch (Exception ex) {
                LOGGER.error("unable to serialize jwks for {}:bundle.{}", domainName, bundleName, ex);
                throw serverError("Unable to generate bundle archive", caller, domainName, principalDomain);
            }
        }

        // the tag and the cached archive cover the bundle revision, the
        // signing key and the included jwks

        final String tag = getPolicyBundleTag(bundle, signingKey, jwksData);
        if (tag.equals(matchingTag)) {
            return Response.status(ResourceException.NOT_MODIFIED).header("ETag", tag).build();
        }

        final String cacheKey = domainName + ":" + bundleName + ":" + tag;

        byte[] archive = policyBundleArchiveCache.getIfPresent(cacheKey);
        if (archive == null) {
            try {
                archive = policyBundleArchiveBuilder.build(domainName, bundleName, bundle,
                        jwksData, signingKey);
            } catch (Exception ex) {
                LOGGER.error("unable to generate policy bundle archive for {}:bundle.{}", domainName, bundleName, ex);
                throw serverError("Unable to generate bundle archive", caller, domainName, principalDomain);
            }
            policyBundleArchiveCache.put(cacheKey, archive);
        }

        return Response.status(ResourceException.OK).entity(archive)
                .type(ZTSConsts.MEDIA_TYPE_GZIP).header("ETag", tag).build();
    }

    @Override
    public PolicyBundleEntries getPolicyBundleEntries(ResourceContext ctx, String domainName, String engine) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        if (engine != null) {
            validate(engine, TYPE_SIMPLE_NAME, principalDomain, caller);
            engine = engine.toLowerCase();
        }

        if (!policyBundleEnabled.get()) {
            throw requestError("Policy bundle support is not enabled", caller, domainName, principalDomain);
        }

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);

        DataCache dataCache = getPolicyBundleDomainCache(ctx, domainName, caller, principalDomain);
        final Principal principal = ((RsrcCtxWrapper) ctx).principal();

        List<PolicyBundleEntry> entries = new ArrayList<>();
        for (Map.Entry<String, PolicyBundle> entry : dataCache.getPolicyBundles().entrySet()) {
            PolicyBundle bundle = entry.getValue();
            if (engine != null && !engine.equals(bundle.getEngine())) {
                continue;
            }
            if (!isPolicyBundleAccessAllowed(principal, domainName, entry.getKey())) {
                continue;
            }
            entries.add(new PolicyBundleEntry().setDomain(domainName).setName(entry.getKey())
                    .setEngine(bundle.getEngine()).setVersion(bundle.getVersion())
                    .setRevision(PolicyBundleArchiveBuilder.getRevision(bundle)));
        }
        return new PolicyBundleEntries().setList(entries);
    }

    String convertEmptyStringToNull(String value) {

        if (value != null && value.isEmpty()) {
            return null;
        } else {
            return value;
        }
    }

    int determineAccessIdTokenTimeout(int tokenTimeout) {
        return (tokenTimeout > idTokenMaxTimeout) ? idTokenMaxTimeout : tokenTimeout;
    }

    int determineOIDCIdTokenTimeout(final String principalDomain, final String principalName, Integer tokenTimeout) {
        if (userDomain.equals(principalDomain)) {
            return userIdentityTimeoutManager.getUserTokenTimeout(principalName, tokenTimeout);
        } else {
            return (tokenTimeout == null || tokenTimeout > idTokenMaxTimeout) ? idTokenMaxTimeout : tokenTimeout;
        }
    }

    Integer convertInstanceExpiryTimeToSeconds(Integer expiryTimeMins) {

        // the expiry time in the instance register/refresh information
        // object is specified in minutes (for the certificate request)
        // so we need to convert it to seconds for our tokens

        if (expiryTimeMins == null || expiryTimeMins <= 0) {
            return null;
        }
        return (expiryTimeMins > Integer.MAX_VALUE / 60) ? Integer.MAX_VALUE : expiryTimeMins * 60;
    }

    int determineTokenTimeout(DataCache data, Set<String> roles, Integer minExpiryTime,
                              Integer maxExpiryTime) {

        // we're going to default our return value to the default token
        // timeout configured in the server

        int tokenTimeout = roleTokenDefaultTimeout;

        if (maxExpiryTime != null && maxExpiryTime > 0) {

            // if our max expiry time is given and it's a positive number then
            // we return that value as our result. We're checking and using the
            // max value first since that allows the biggest opportunity on the
            // client side to cache the token and return on subsequent requests

            tokenTimeout = maxExpiryTime;

        } else if (minExpiryTime != null && minExpiryTime > roleTokenDefaultTimeout) {

            // now we return the min value but only if it's bigger than our
            // default value (if the client is looking for a token that's smaller
            // than the default timeout, then they would have specified their
            // desired smaller value as the max timeout and the first if block
            // would have set accordingly.

            tokenTimeout = minExpiryTime;
        }

        // however, we're not going to allow the client to ask for unlimited
        // tokens so we'll max it out to the server's configured max timeout

        if (tokenTimeout > roleTokenMaxTimeout) {
            tokenTimeout = roleTokenMaxTimeout;
        }

        // fetch the configured max allowed value for all roles in the set
        // if it's configured and is less that what we have determined so
        // far then we'll reduce it to the configured value

        int maxAllowedExpirySecs = getConfiguredTokenExpiryTimeMins(data, roles) * 60;
        if (maxAllowedExpirySecs > 0 && maxAllowedExpirySecs < tokenTimeout) {
            tokenTimeout = maxAllowedExpirySecs;
        }

        return tokenTimeout;
    }

    int determineTokenExchangeTimeout(DataCache data, Set<String> roles, AccessTokenRequest accessTokenRequest,
            long issueTime, final String principalDomain, final String caller) {

        int tokenTimeout = determineTokenTimeout(data, roles, null, accessTokenRequest.getExpiryTime());
        OAuth2Token subjectToken = accessTokenRequest.getSubjectTokenObj();
        // Also recognize the signed token type when an access token is submitted as a generic JWT.
        if (!ZTSConsts.OAUTH_TOKEN_TYPE_ACCESS.equals(accessTokenRequest.getSubjectTokenType())
                && !JwtsHelper.TYPE_AT_JWT.equalsIgnoreCase(subjectToken.getTokenType())) {
            return tokenTimeout;
        }

        // An exchanged access token must not outlive its subject access token.
        // Apply this after the existing request, server, role, and domain limits.

        long subjectExpiryTime = subjectToken.getExpiryTime();
        if (subjectExpiryTime <= issueTime) {
            throw requestError("Subject access token has expired", caller,
                    accessTokenRequest.getAudience(), principalDomain);
        }

        return (int) Math.min(tokenTimeout, subjectExpiryTime - issueTime);
    }

    int getConfiguredTokenExpiryTimeMins(DataCache data, Set<String> roles) {

        // first we're going to determine the min allowed expiry
        // time for the given set of roles

        int maxAllowedExpiry = 0;
        for (String role : roles) {
            RoleMeta rm = data.getRoleMeta(role);
            if (rm == null) {
                continue;
            }
            Integer tokenExpiryMins = rm.getTokenExpiryMins();
            if (tokenExpiryMins == null) {
                continue;
            }
            if (tokenExpiryMins > 0 && (maxAllowedExpiry == 0 || tokenExpiryMins < maxAllowedExpiry)) {
                maxAllowedExpiry = tokenExpiryMins;
            }
        }

        // if we don't have a value specified then we're going
        // to look at the domain value if one is configured

        if (maxAllowedExpiry == 0) {
            Integer tokenExpiryMins = data.getDomainData().getTokenExpiryMins();
            if (tokenExpiryMins != null && tokenExpiryMins > 0) {
                maxAllowedExpiry = tokenExpiryMins;
            }
        }

        return maxAllowedExpiry;
    }

    public TenantDomains getTenantDomains(ResourceContext ctx, String providerDomainName,
                                          String userName, String roleName, String serviceName) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(providerDomainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(userName, TYPE_ENTITY_NAME, principalDomain, caller);
        if (roleName != null) {
            validate(roleName, TYPE_ENTITY_NAME, principalDomain, caller);
        }
        if (serviceName != null) {
            validate(serviceName, TYPE_SERVICE_NAME, principalDomain, caller);
        }

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        providerDomainName = providerDomainName.toLowerCase();
        setRequestDomain(ctx, providerDomainName);
        if (roleName != null) {
            roleName = roleName.toLowerCase();
        }
        if (serviceName != null) {
            serviceName = serviceName.toLowerCase();
        }
        userName = normalizeDomainAliasUser(userName.toLowerCase());

        // first retrieve our domain data object from the cache

        DataCache data = dataStore.getDataCache(providerDomainName);
        if (data == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("getTenantDomains: No such provider domain: " + providerDomainName,
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // if the username does not contain a domain then we'll assume
        // user domain and handle accordingly

        if (userName.indexOf('.') == -1) {
            userName = this.userDomain + "." + userName;
        }

        roleName = convertEmptyStringToNull(roleName);
        String[] requestedRoleList = null;
        if (roleName != null) {
            requestedRoleList = roleName.split(",");
        }

        // process our request and retrieve the roles for the principal

        Set<String> roles = new HashSet<>();

        dataStore.getAccessibleRoles(data, providerDomainName, userName,
                requestedRoleList, false, roles, false);

        // we are going to process the list and only keep the tenant
        // domains - this is based on the role names since our tenant
        // roles are named: <service>.tenant.<domain>.[<resource_group>.]<action>

        Set<String> domainNames = new HashSet<>();
        for (String role : roles) {

            String domainName = retrieveTenantDomainName(role, serviceName);
            if (domainName != null) {
                domainNames.add(domainName);
            }
        }

        TenantDomains tenantDomains = new TenantDomains();
        tenantDomains.setTenantDomainNames(new ArrayList<>(domainNames));

        return tenantDomains;
    }

    String retrieveTenantDomainName(String roleName, String serviceName) {

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("retrieveTenantDomainName: Processing role name: {}", roleName);
        }

        // roles are named: <service>.tenant.<domain>.[<resource_group>.]<action>
        // so we're going to do the easy checks first
        // check 1: we must have at least 4 components

        String[] comps = roleName.split("\\.");
        if (comps.length < 4) {
            return null;
        }

        // check 2: our second component must be the word tenant

        if (!comps[1].equals("tenant")) {
            return null;
        }

        // check 3: if service name is given, it must be the first component

        if (serviceName != null && !comps[0].equals(serviceName)) {
            return null;
        }

        // if we have 4 components then component 3 is the domain name

        if (comps.length == 4) {

            // verify it's a valid domain name before returning

            if (dataStore.getDataCache(comps[2]) == null) {
                return null;
            }

            return comps[2];
        }

        // so if we have more components than 4 then we have two
        // choices to deal with: with and without resource groups
        // first let's generate into two strings - one assuming
        // to be the resource group

        String resourceGroup = comps[comps.length - 2];
        StringBuilder domainNameBuf = new StringBuilder(512).append(comps[2]);
        for (int i = 3; i < comps.length - 2; i++) {
            domainNameBuf.append('.').append(comps[i]);
        }

        // first we're going to assume the resource group as part
        // of the domain name and see if that domain exists

        String fullDomainName = domainNameBuf + "." + resourceGroup;
        if (dataStore.getDataCache(fullDomainName) != null) {
            return fullDomainName;
        }

        // now let's try without the resource group part

        fullDomainName = domainNameBuf.toString();
        if (dataStore.getDataCache(fullDomainName) != null) {
            return fullDomainName;
        }

        // we didn't have valid domain

        return null;
    }

    boolean isAuthorizedProxyUser(Set<String> proxyUsers, String principal) {
        if (proxyUsers == null) {
            return false;
        }
        return proxyUsers.contains(principal);
    }

    void checkRoleTokenAuthorizedServiceRequest(final Principal principal,
                                                final String domainName, final String caller) {

        final String authorizedService = principal.getAuthorizedService();

        // if principal is not an authorized service token then
        // we have nothing to check for

        if (StringUtil.isEmpty(authorizedService)) {
            return;
        }

        // extract the domain from the authorized service and make
        // sure it matches to the requested domain value

        int idx = authorizedService.lastIndexOf('.');
        final String checkDomain = authorizedService.substring(0, idx);

        if (!domainName.equals(checkDomain)) {
            throw forbiddenError("Authorized service domain " + checkDomain +
                            " does not match request domain " + domainName, caller,
                    domainName, principal.getDomain());
        }
    }

    // Token interface
    @Override
    public RoleToken getRoleToken(ResourceContext ctx, String domainName, String roleNames,
                                  Integer minExpiryTime, Integer maxExpiryTime, String proxyForPrincipal) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        if (roleNames != null && !roleNames.isEmpty()) {
            validate(roleNames, TYPE_ENTITY_LIST, principalDomain, caller);
        }
        if (proxyForPrincipal != null && !proxyForPrincipal.isEmpty()) {
            validate(proxyForPrincipal, TYPE_ENTITY_NAME, principalDomain, caller);
        }

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);
        if (roleNames != null) {
            roleNames = roleNames.toLowerCase();
        }
        if (proxyForPrincipal != null) {
            proxyForPrincipal = normalizeDomainAliasUser(proxyForPrincipal.toLowerCase());
        }

        // get our principal's name

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        String principalName = principal.getFullName();

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("getRoleToken(domain: {}, principal: {}, role-name: {}, proxy-for: {})",
                    domainName, principalName, roleNames, proxyForPrincipal);
        }

        // do not allow empty (not null) values for role

        roleNames = convertEmptyStringToNull(roleNames);
        proxyForPrincipal = convertEmptyStringToNull(proxyForPrincipal);

        if (leastPrivilegePrincipal && roleNames == null) {
            throw requestError("getRoleToken: Client must specify a roleName to request a token for",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // we can only have a proxy for principal request if the original
        // caller is authorized for such operations

        if (proxyForPrincipal != null && !isAuthorizedProxyUser(authorizedProxyUsers, principalName)) {
            LOGGER.error("getRoleToken: Principal {} not authorized for proxy role token request", principalName);
            throw forbiddenError("getRoleToken: Principal: " + principalName
                            + " not authorized for proxy role token request", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // first retrieve our domain data object from the cache

        DataCache data = dataStore.getDataCache(domainName);
        if (data == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("getRoleToken: No such domain: " + domainName, caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // check if the authorized service domain matches to the
        // requested domain name

        checkRoleTokenAuthorizedServiceRequest(principal, domainName, caller);

        // we need to convert our request role name into array since
        // it could contain multiple values separated by commas

        String[] requestedRoleList = null;
        if (roleNames != null) {
            requestedRoleList = roleNames.split(",");
        }

        // process our request and retrieve the roles for the principal

        Set<String> roles = new HashSet<>();
        dataStore.getAccessibleRoles(data, domainName, principalName, requestedRoleList,
                false, roles, false);

        if (roles.isEmpty()) {
            throw forbiddenError(tokenErrorMessage(caller, principalName, domainName, requestedRoleList),
                    caller, domainName, principalDomain);
        }

        // log if the principal was authorized for any roles that were not
        // part of the requested role list

        logUnrequestedRoles(principalName, requestedRoleList, roles);

        // if this is proxy for operation then we want to make sure that
        // both principals have access to the same set of roles so we'll
        // remove any roles that are authorized by only one of the principals

        String proxyUser = null;
        if (proxyForPrincipal != null) {
            Set<String> rolesForProxy = new HashSet<>();
            dataStore.getAccessibleRoles(data, domainName, proxyForPrincipal,
                    requestedRoleList, false, rolesForProxy, false);
            roles.retainAll(rolesForProxy);

            // check again in case we removed all the roles and ended up
            // with an empty set

            if (roles.isEmpty()) {
                throw forbiddenError(tokenErrorMessage(caller, proxyForPrincipal, domainName, requestedRoleList),
                        caller, domainName, principalDomain);
            }

            // we need to switch our principal and proxy for user

            proxyUser = principalName;
            principalName = proxyForPrincipal;
        }

        // if the request was done by a role certificate we need to make sure
        // that it is issued for the roles we're returning in the role token

        if (!isPrincipalRoleCertificateAccessValid(principal, domainName, roles)) {
            throw forbiddenError("getRoleToken: Role based Principal does not include all roles",
                    caller, domainName, principalDomain);
        }

        // generate and return role token

        int tokenTimeout = determineTokenTimeout(data, roles, minExpiryTime, maxExpiryTime);
        List<String> roleList = new ArrayList<>(roles);
        boolean domainCompleteRoleSet = (includeRoleCompleteFlag && roleNames == null);
        ServerPrivateKey privateKey = getServerPrivateKey(keyAlgoForProprietaryObjects);
        com.yahoo.athenz.auth.token.RoleToken token =
                new com.yahoo.athenz.auth.token.RoleToken.Builder(ZTS_ROLE_TOKEN_VERSION, domainName, roleList)
                        .expirationWindow(tokenTimeout).host(serverHostName).keyId(privateKey.getId())
                        .principal(principalName).ip(ServletRequestUtil.getRemoteAddress(ctx.request()))
                        .proxyUser(proxyUser).domainCompleteRoleSet(domainCompleteRoleSet).build();
        token.sign(privateKey.getKey());

        RoleToken roleToken = new RoleToken();
        roleToken.setToken(token.getSignedToken());
        roleToken.setExpiryTime(token.getExpiryTime());

        return roleToken;
    }

    void logUnrequestedRoles(final String principalName, String[] requestedRoleList, Set<String> roles) {

        // if the feature is not enabled or the caller did not request any
        // specific roles then there is nothing to check since the principal
        // is getting all of its roles

        if (!logUnrequestedRolesEnabled || requestedRoleList == null || requestedRoleList.length == 0) {
            return;
        }

        // log each role in our result set that was not part of the
        // requested role list

        for (String role : roles) {
            boolean requested = false;
            for (String requestedRole : requestedRoleList) {
                if (role.equalsIgnoreCase(requestedRole)) {
                    requested = true;
                    break;
                }
            }
            if (!requested) {
                LOGGER.info("principal {} was authorized for role {} which was not part of the requested role list",
                        principalName, role);
            }
        }
    }

    String tokenErrorMessage(final String caller, final String principalName, final String domainName,
                             String[] requestedRoleList) {

        final String roleComment = requestedRoleList == null ? "any role" : "the requested role(s)";
        return caller + ": principal " + principalName + " is not included in "
                + roleComment + " in domain " + domainName;
    }

    void validateProxyForPrincipalValue(final String proxyName, final String principalName,
                                        final String principalDomain, final String caller) {

        if (StringUtil.isEmpty(proxyName)) {
            return;
        }

        // validate name matches our schema

        validate(proxyName, TYPE_ENTITY_NAME, principalDomain, caller);

        // we can only have a proxy for principal request if the original
        // caller is authorized for such operations

        if (!isAuthorizedProxyUser(authorizedProxyUsers, principalName)) {
            LOGGER.error("Principal {} not authorized for proxy role token request", principalName);
            throw forbiddenError("Principal: " + principalName + " not authorized for proxy access token request",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }
    }

    @Override
    public Response getOIDCResponse(ResourceContext ctx, String responseType, String clientId, String redirectUri,
                                    String scope, String state, String nonce, String keyType, Boolean fullArn,
                                    Integer timeout, String output, Boolean roleInAudClaim, Boolean allScopePresent) {

        final String caller = ctx.getApiName();

        final String principalDomain = logPrincipalAndGetDomain(ctx);
        validateOIDCRequest(ctx.request(), principalDomain, caller);

        validate(nonce, TYPE_ENTITY_NAME, principalDomain, caller);
        validate(clientId, TYPE_SERVICE_NAME, principalDomain, caller);
        if (!StringUtil.isEmpty(state)) {
            validate(state, TYPE_ENTITY_NAME, principalDomain, caller);
        }
        if (!StringUtil.isEmpty(keyType)) {
            validate(keyType, TYPE_SIMPLE_NAME, principalDomain, caller);
        }
        clientId = clientId.toLowerCase();

        // get our principal's name

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        final String principalName = principal.getFullName();

        // verify we have a valid client id

        final String domainName = AthenzUtils.extractPrincipalDomainName(clientId);
        if (domainName == null) {
            throw requestError("Invalid client id", caller, principal.getDomain(), principalDomain);
        }
        setRequestDomain(ctx, domainName);

        // first retrieve our domain data object from the cache

        DataCache data = dataStore.getDataCache(domainName);
        if (data == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("No such domain: " + domainName, caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // validate redirect uri. if we're asked for the json output then
        // redirect uri is optional since we don't really need to rely on
        // the Location header to get the id token

        if (!ZTSConsts.JSON.equalsIgnoreCase(output) || !StringUtil.isEmpty(redirectUri)) {
            if (!validateOidcRedirectUri(data.getDomainData(), clientId, redirectUri)) {
                throw requestError("invalid redirect uri", caller, principal.getDomain(), principalDomain);
            }
        }

        // validate the request data. For now, we only support the implicit flow
        // of oidc and return id tokens without access tokens

        if (!ZTSConsts.ZTS_OPENID_RESPONSE_IT_ONLY.equals(responseType)) {
            throw requestError("invalid response type", caller, principal.getDomain(), principalDomain);
        }

        // we must have scope provided, so we know what access
        // the client is looking for

        if (StringUtil.isEmpty(scope)) {
            throw requestError("no scope provided", caller, principal.getDomain(), principalDomain);
        }

        // our scopes are space separated list of values. Any groups
        // scopes are preferred over any role scopes

        IdTokenScope tokenScope = new IdTokenScope(scope);

        // check if the authorized service domain matches to the
        // requested domain name

        checkRoleTokenAuthorizedServiceRequest(principal, domainName, caller);

        // validate principal object to make sure we're not
        // processing a role identity, and instead we require
        // a service identity

        validatePrincipalNotRoleIdentity(principal, caller);

        // now let's process our requests and see if we need to extract
        // either groups or roles for our response

        List<String> idTokenGroups = null;
        if (tokenScope.isGroupsScope()) {

            idTokenGroups = processIdTokenGroups(principalName, tokenScope, domainName,
                    allScopePresent, principalDomain, caller);

        } else if (tokenScope.isRolesScope()) {

            idTokenGroups = processIdTokenRoles(principalName, tokenScope, domainName, fullArn,
                    allScopePresent, principalDomain, caller);
        }

        long iat = System.currentTimeMillis() / 1000;

        IdToken idToken = new IdToken();
        idToken.setVersion(1);
        idToken.setAudience(getIdTokenAudience(clientId, roleInAudClaim, idTokenGroups));
        idToken.setSubject(principalName);
        idToken.setIssuer(issuerResolver.getIDTokenIssuer(ctx.request(), null));
        idToken.setNonce(nonce);
        idToken.setGroups(idTokenGroups);
        idToken.setIssueTime(iat);
        idToken.setAuthTime(iat);
        idToken.setPrincipalIssuer(principal.getIssuerIdentity());

        // for user principals we're going to use the default 1 hour while for
        // service principals 12 hours as the max timeout, unless the client
        // is explicitly asking for something smaller.

        long expiryTime = iat + determineOIDCIdTokenTimeout(principalDomain, principalName, timeout);
        idToken.setExpiryTime(expiryTime);

        ServerPrivateKey signPrivateKey = getSignPrivateKey(keyType);
        final String signedIdToken = idToken.getSignedToken(signPrivateKey.getKey(), signPrivateKey.getId(), signPrivateKey.getAlgorithm());
        String location = null;
        if (!StringUtil.isEmpty(redirectUri)) {
            location = redirectUri + "#id_token=" + signedIdToken;
            if (!StringUtil.isEmpty(state)) {
                location += "&state=" + state;
            }
        }

        // based on the output argument we'll just return 200 with response object
        // or redirect with the location header set in both cases

        if (ZTSConsts.JSON.equalsIgnoreCase(output)) {
            OIDCResponse oidcResponse = new OIDCResponse()
                    .setId_token(signedIdToken)
                    .setSuccess(true)
                    .setVersion(1)
                    .setToken_type(ZTSConsts.ZTS_OPENID_RESPONSE_TOKEN_TYPE + responseType)
                    .setExpiration_time(expiryTime);
            Response.ResponseBuilder builder = Response.status(ResourceException.OK).entity(oidcResponse);
            if (location != null) {
                builder = builder.header("Location", location);
            }
            return builder.build();
        } else {
            return Response.status(ResourceException.FOUND).header("Location", location).build();
        }
    }

    String getIdTokenAudience(final String clientId, Boolean includeGroup, List<String> idTokenGroups) {
        return (includeGroup == Boolean.TRUE && idTokenGroups != null && idTokenGroups.size() == 1) ?
                clientId + ":" + idTokenGroups.get(0) : clientId;
    }

    String getAccessTokenAudience(final String domainName, boolean roleInAudClaim, List<String> roles) {
        return (roleInAudClaim && roles != null && roles.size() == 1) ?
                domainName + ":" + roles.get(0) : domainName;
    }

    List<String> processIdTokenGroups(final String principalName, IdTokenScope tokenRequest,
                                      final String clientIdDomainName, Boolean allScopePresent,
                                      final String principalDomain, final String caller) {

        List<String> tokenGroups;
        Set<String> domainNames = tokenRequest.getDomainNames();
        if (domainNames.isEmpty()) {
            tokenGroups = processDomainIdTokenGroups(principalName, clientIdDomainName,
                    null, principalDomain, caller);
        } else {
            boolean groupsRequested = false;
            tokenGroups = new ArrayList<>();
            for (String domainName : domainNames) {
                Set<String> groupNames = tokenRequest.getGroupNames(domainName);
                if (groupNames != null) {
                    groupsRequested = true;
                }
                List<String> groups = processDomainIdTokenGroups(principalName, domainName,
                        groupNames, principalDomain, caller);

                // if we're asked to verify all scopes are present, then we need to
                // make sure the number of groups returned matches the number of groups
                // requested. If not, then we'll return an error

                if (allScopePresent == Boolean.TRUE && groupNames != null) {
                    if (groups == null || groups.size() != groupNames.size()) {
                        throw forbiddenError("principal not included in all requested groups", caller,
                                clientIdDomainName, principalDomain);
                    }
                }

                if (groups != null) {
                    tokenGroups.addAll(groups);
                }
            }

            // we return failure if we don't have access to any groups but
            // the call specifically requested some

            if (tokenGroups.isEmpty()) {
                if (groupsRequested) {
                    throw forbiddenError("principal not included in requested groups", caller,
                            clientIdDomainName, principalDomain);
                } else {
                    tokenGroups = null;
                }
            }
        }
        return tokenGroups;
    }

    List<String> processDomainIdTokenGroups(final String principalName, final String domainName, Set<String> groupNames,
                                            final String principalDomain, final String caller) {

        // first validate the input

        if (groupNames != null) {
            for (String groupName : groupNames) {
                validate(groupName, TYPE_ENTITY_NAME, principalDomain, caller);
            }
        }

        DataCache data = dataStore.getDataCache(domainName);
        if (data == null) {
            throw notFoundError("No such domain: " + domainName, caller, domainName, principalDomain);
        }

        // process our request and retrieve the groups for the principal

        List<String> groups = dataStore.getPrincipalGroups(principalName, domainName, groupNames);
        return getIdTokenGroupsFromGroups(groups, domainName);
    }

    List<String> processIdTokenRoles(final String principalName, IdTokenScope tokenRequest,
                                     final String clientIdDomainName, Boolean fullArn, Boolean allScopePresent,
                                     final String principalDomain, final String caller) {

        List<String> tokenRoles;
        Set<String> domainNames = tokenRequest.getDomainNames();
        if (domainNames.isEmpty()) {
            tokenRoles = processDomainIdTokenRoles(principalName, clientIdDomainName,
                    null, fullArn, principalDomain, caller);
        } else {
            // first let's determine if we need to return the full arn or not
            // if multiple domains specified - then yes
            // if single domain but does not match client id domain name - then yes

            if (domainNames.size() > 1 || !clientIdDomainName.equalsIgnoreCase(domainNames.stream().findFirst().get())) {
                fullArn = Boolean.TRUE;
            }

            boolean rolesRequested = false;
            tokenRoles = new ArrayList<>();
            for (String domainName : domainNames) {

                String[] roleNames = tokenRequest.getRoleNames(domainName);
                if (roleNames != null) {
                    rolesRequested = true;
                }
                List<String> roles = processDomainIdTokenRoles(principalName, domainName,
                        roleNames, fullArn, principalDomain, caller);

                // if we're asked to verify all scopes are present, then we need to
                // make sure the number of roles returned matches the number of roles
                // requested. If not, then we'll return an error

                if (allScopePresent == Boolean.TRUE && roleNames != null) {
                    if (roles == null || roles.size() != roleNames.length) {
                        throw forbiddenError("principal not included in all requested roles", caller,
                                clientIdDomainName, principalDomain);
                    }
                }

                if (roles != null) {
                    tokenRoles.addAll(roles);
                }
            }

            // we return failure if we don't have access to any roles but
            // the call specifically requested some

            if (tokenRoles.isEmpty()) {
                if (rolesRequested) {
                    throw forbiddenError("principal not included in requested roles", caller,
                            clientIdDomainName, principalDomain);
                } else {
                    tokenRoles = null;
                }
            }
        }
        return tokenRoles;
    }

    List<String> processDomainIdTokenRoles(final String principalName, final String domainName, String[] roleNames,
                                           Boolean fullArn, final String principalDomain, final String caller) {

        // first validate the input

        if (roleNames != null) {
            for (String roleName : roleNames) {
                validate(roleName, TYPE_ENTITY_NAME, principalDomain, caller);
            }
        }

        DataCache data = dataStore.getDataCache(domainName);
        if (data == null) {
            throw notFoundError("No such domain: " + domainName, caller, domainName, principalDomain);
        }

        // process our request and retrieve the roles for the principal

        Set<String> roles = new HashSet<>();
        dataStore.getAccessibleRoles(data, domainName, principalName, roleNames, true, roles, false);
        return getIdTokenGroupsFromRoles(roles, domainName, fullArn);
    }

    boolean validateOidcRedirectUri(DomainData domainData, final String clientId, final String redirectUri) {

        // make sure we have valid data

        if (domainData == null) {
            return false;
        }

        // if the service has an endpoint specified then the value
        // of the redirect uri must match that value

        com.yahoo.athenz.zms.ServiceIdentity service = lookupZMSServiceIdentity(domainData, clientId);
        if (service == null) {
            return false;
        }
        final String serviceEndpoint = service.getProviderEndpoint();
        if (!StringUtil.isEmpty(serviceEndpoint) && serviceEndpoint.equalsIgnoreCase(redirectUri)) {
            return true;
        }

        // make sure we have a redirect uri suffix configured

        if (StringUtil.isEmpty(redirectUriSuffix)) {
            return false;
        }

        // otherwise, we're going to auto generate the redirect uri
        // based on our client id and make sure they match. since
        // our service is valid, it must have a domain and service
        // components. we need to generate domain name based on
        // our athenz domain name where .'s are converted to dashes.
        // e.g. athenz.prod.api will become api.athenz-prod

        int idx = clientId.lastIndexOf('.');
        final String serviceName = clientId.substring(idx + 1);
        final String dashDomain = clientId.substring(0, idx).replace('.', '-');

        final String generatedRedirectUri = "https://" + serviceName + "." + dashDomain + redirectUriSuffix;
        return generatedRedirectUri.equalsIgnoreCase(redirectUri);
    }

    List<String> getIdTokenGroupsFromGroups(List<String> groups, final String domainName) {
        if (groups == null) {
            return null;
        }
        return groups.stream().map(group -> ResourceUtils.groupResourceName(domainName, group))
                .collect(Collectors.toList());
    }

    List<String> getIdTokenGroupsFromRoles(Set<String> roles, final String domainName, Boolean fullArn) {
        if (roles.isEmpty()) {
            return null;
        }
        if (fullArn != Boolean.TRUE) {
            return new ArrayList<>(roles);
        }
        return roles.stream().map(role -> ResourceUtils.roleResourceName(domainName, role))
                .collect(Collectors.toList());
    }

    ServerPrivateKey getServerPrivateKey(final String keyType) {

        // look for the preferred key type - RSA or EC.
        // if the preferred key type is not available then default
        // to the other algorithm - e.g. if the preferred is EC
        // and EC key is not available, then default to RSA.

        ServerPrivateKey serverPrivateKey;
        switch (keyType) {
            case ZTSConsts.RSA:
                serverPrivateKey = privateRSAKey;
                if (serverPrivateKey == null) {
                    serverPrivateKey = privateECKey;
                }
                break;
            case ZTSConsts.EC:
            default:
                serverPrivateKey = privateECKey;
                if (serverPrivateKey == null) {
                    serverPrivateKey = privateRSAKey;
                }
                break;
        }

        // Before returning, check again if we have a valid key
        // and if not then it indicates that both RSA and EC keys
        // are null, thus we must have the original single key
        // specified, so that's what we'll return.

        if (serverPrivateKey == null) {
            serverPrivateKey = privateOrigKey;
        }
        return serverPrivateKey;
    }

    ServerPrivateKey getSignPrivateKey(final String keyType) {

        // if we don't have a key-type requested then we'll just
        // to our standard server signing key

        if (StringUtil.isEmpty(keyType)) {
            return getServerPrivateKey(keyAlgoForJsonWebObjects);
        }

        // otherwise, look for the expected key type. if the key type
        // is invalid or the server doesn't have it configured, then
        // we'll fall back to the server standard signing key as well

        ServerPrivateKey serverPrivateKey = null;
        switch (keyType.toUpperCase()) {
            case ZTSConsts.RSA:
                serverPrivateKey = privateRSAKey;
                break;
            case ZTSConsts.EC:
                serverPrivateKey = privateECKey;
                break;
        }
        if (serverPrivateKey == null) {
            serverPrivateKey = getServerPrivateKey(keyAlgoForJsonWebObjects);
        }
        return serverPrivateKey;
    }

    String extractTokenValue(final String request) {

        if (StringUtil.isEmpty(request)) {
            return null;
        }

        String token = null;
        String[] comps = request.split("&");
        for (String comp : comps) {
            int idx = comp.indexOf('=');
            if (idx == -1) {
                if (LOGGER.isDebugEnabled()) {
                    LOGGER.debug("postIntrospectRequest: skipping invalid component: {}", comp);
                }
                continue;
            }
            final String key = comp.substring(0, idx);
            final String value = comp.substring(idx + 1);
            if (KEY_TOKEN.equals(key)) {
                token = value;
                break;
            }
        }

        return token;
    }

    @Override
    public IntrospectResponse postIntrospectRequest(ResourceContext ctx, String request) {

        final String caller = ctx.getApiName();

        final String principalDomain = logPrincipalAndGetDomain(ctx);
        validateRequest(ctx.request(), principalDomain, caller);

        if (!introspectSupportEnabled) {
            throw requestError("postIntrospectRequest: Introspection is not supported", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }
        // extract the token from the request body

        final String token = extractTokenValue(request);
        if (StringUtil.isEmpty(token)) {
            throw requestError("postIntrospectRequest: No token provided", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        ZTSAccessToken accessToken = null;
        try {
            accessToken = new ZTSAccessToken(token, dataStore, authorizer, ((RsrcCtxWrapper) ctx).principal());
        } catch (Exception ex) {
            LOGGER.error("postIntrospectRequest: Unable to parse token: {}", ex.getMessage());
        }

        if (accessToken == null) {
            return new IntrospectResponse().setActive(false);
        } else {
            return new IntrospectResponse().setActive(true)
                    .setAud(accessToken.getAudience())
                    .setExp(accessToken.getExpiryTime())
                    .setIat(accessToken.getIssueTime())
                    .setIss(accessToken.getIssuer())
                    .setAuth_time(accessToken.getAuthTime())
                    .setSub(accessToken.getSubject())
                    .setScope(accessToken.getScopeStd())
                    .setVer(accessToken.getVersion())
                    .setClient_id(accessToken.getClientId())
                    .setJti(accessToken.getJwtId())
                    .setUid(accessToken.getUserId())
                    .setProxy(accessToken.getProxyPrincipal())
                    .setAuthorization_details(accessToken.getAuthorizationDetails());
        }
    }

    @Override
    public AccessTokenResponse postAccessTokenRequest(ResourceContext ctx, String request) {

        final String caller = ctx.getApiName();

        String principalDomain = logPrincipalAndGetDomain(ctx);
        Principal principal = ((RsrcCtxWrapper) ctx).principal();

        // if our principal domain is null, then most likely the authentication
        // is set as optional and the request body contains the jwt token.
        // we need to set the domain as unknown and will carry out the remaining
        // checks once we extract the principal from the request body

        if (principalDomain == null) {
            principalDomain = ZTSConsts.ZTS_UNKNOWN_DOMAIN;
        }

        if (StringUtil.isEmpty(request)) {
            throw requestError("Empty request body", caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // decode and store the attributes that could exist in our
        // request body

        AccessTokenRequest accessTokenRequest;
        try {
            accessTokenRequest = new AccessTokenRequest(request, tokenConfigOptions);
            if (principal == null) {
                principal = accessTokenRequest.getPrincipal();
                ((RsrcCtxWrapper) ctx).setPrincipal(principal);
                principalDomain = logPrincipalAndGetDomain(ctx);
            }
        } catch (IllegalArgumentException ex) {
            throw requestError(ex.getMessage(), caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        setAccessTokenRequestLogData(ctx, accessTokenRequest, principal);

        validateRequest(ctx.request(), principalDomain, caller, false,
            accessTokenRequest.getRequestType() == RequestType.ID_TOKEN_EXCHANGE);

        // if our principal is still null, then our request was not properly
        // authenticated so we'll return as such.

        if (principal == null) {
            throw authError("Unauthenticated request", caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        if (!StringUtil.isEmpty(accessTokenRequest.getKeyType())) {
            validate(accessTokenRequest.getKeyType(), TYPE_SIMPLE_NAME, principalDomain, caller);
        }

        // validate the optional DPoP proof only after the client is authenticated
        // so unauthenticated callers can't trigger signature verification. If
        // the feature is disabled, the header is ignored and a bearer token is
        // issued as permitted by RFC 9449 section 5

        if (dpopProofValidator != null) {
            try {
                accessTokenRequest.setDPoPJwkThumbprint(dpopProofValidator.validate(ctx.request(), principal));
            } catch (DPoPProofException ex) {
                LOGGER.info("postAccessTokenRequest: invalid DPoP proof from {}: {}",
                        principal.getFullName(), ex.getMessage());
                throw requestError("invalid_dpop_proof: " + ex.getMessage(), caller,
                        ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
            }
            if (accessTokenRequest.getDPoPJwkThumbprint() != null) {
                setAccessTokenRequestLogData(ctx, accessTokenRequest, principal);
            }
        }

        // handle the request based on the type of token requested

        switch (accessTokenRequest.getRequestType()) {
            case JAG_TOKEN_EXCHANGE:
                return processJAGTokenIssueRequest(ctx, principal, accessTokenRequest, principalDomain, caller);
            case JAG_JWT_BEARER:
                return processJAGTokenExchangeRequest(ctx, principal, accessTokenRequest, principalDomain, caller);
            case ID_TOKEN_EXCHANGE:
                return processIdTokenExchangeRequest(ctx, principal, accessTokenRequest, principalDomain, caller);
            case ACCESS_TOKEN_EXCHANGE:
                return processAccessTokenExchangeRequest(ctx, principal, accessTokenRequest, principalDomain, caller);
            case ACCESS_TOKEN:
            default:
                return processAccessTokenStandardRequest(ctx, principal, accessTokenRequest, principalDomain, caller);
        }
    }

    private void setAccessTokenRequestLogData(ResourceContext ctx, AccessTokenRequest accessTokenRequest,
            Principal principal) {

        // we want to log the request body in our access log so
        // we know what is the client asking for, but we'll just
        // limit the request up to 1K

        if (accessTokenRequest.getRequestType() == RequestType.JAG_TOKEN_EXCHANGE ||
                accessTokenRequest.getRequestType() == RequestType.JAG_JWT_BEARER) {
            setJAGAccessLogData(ctx, accessTokenRequest, principal, null, null);
        } else {
            ctx.request().setAttribute(ACCESS_LOG_ADDL_QUERY, accessTokenRequest.getQueryLogData());
        }
    }

    String accessTokenType(AccessTokenRequest accessTokenRequest) {
        return accessTokenRequest.getDPoPJwkThumbprint() != null ? OAUTH_DPOP_TOKEN : OAUTH_BEARER_TOKEN;
    }

    private void setJAGAccessLogData(ResourceContext ctx, AccessTokenRequest request, Principal client,
            String subjectIdentity, String issuedTokenJti) {

        // The source token has already been validated by AccessTokenRequest. Log its
        // subject even when a later authorization check fails. The resolved Athenz
        // identity and the issued token id are added only after successful issuance.

        final boolean issuingJAG = request.getRequestType() == RequestType.JAG_TOKEN_EXCHANGE;
        final OAuth2Token sourceToken = issuingJAG ? request.getSubjectTokenObj() : request.getJagTokenObj();
        StringBuilder query = new StringBuilder(request.getQueryLogData());
        appendAccessLogQueryParam(query, "token_operation", issuingJAG ? "id_jag_issue" : "id_jag_exchange");
        appendAccessLogQueryParam(query, "client", client == null ? null : client.getFullName());
        appendAccessLogQueryParam(query, "token_subject", sourceToken.getSubject());
        appendAccessLogQueryParam(query, "subject", subjectIdentity);
        appendAccessLogQueryParam(query, "jag_jti", issuingJAG ? issuedTokenJti : sourceToken.getJwtId());
        if (!issuingJAG) {
            appendAccessLogQueryParam(query, "access_token_jti", issuedTokenJti);
        }
        ctx.request().setAttribute(ACCESS_LOG_ADDL_QUERY, query.toString());
    }

    private void appendAccessLogQueryParam(StringBuilder query, String name, String value) {
        if (StringUtil.isEmpty(value)) {
            return;
        }
        String encodedValue = URLEncoder.encode(value, StandardCharsets.UTF_8);
        if (encodedValue.length() > JAG_ACCESS_LOG_VALUE_MAX_LENGTH) {
            // Keep the encoded value bounded without splitting a UTF-8 character or
            // a percent escape. ZTS-issued token ids are UUIDs and remain intact.
            StringBuilder prefix = new StringBuilder(JAG_ACCESS_LOG_VALUE_MAX_LENGTH);
            for (int offset = 0; offset < value.length();) {
                int codePoint = value.codePointAt(offset);
                String encodedCodePoint = URLEncoder.encode(new String(Character.toChars(codePoint)),
                        StandardCharsets.UTF_8);
                if (prefix.length() + encodedCodePoint.length() >
                        JAG_ACCESS_LOG_VALUE_MAX_LENGTH - JAG_ACCESS_LOG_TRUNCATED_MARKER.length()) {
                    break;
                }
                prefix.append(encodedCodePoint);
                offset += Character.charCount(codePoint);
            }
            encodedValue = prefix.append(JAG_ACCESS_LOG_TRUNCATED_MARKER).toString();
        }
        if (query.length() > 0) {
            query.append('&');
        }
        query.append(name).append('=').append(encodedValue);
    }

    AccessTokenResponse processAccessTokenExchangeRequest(ResourceContext ctx, Principal principal,
            AccessTokenRequest accessTokenRequest, final String principalDomain, final String caller) {

        // authorized service principal is not allowed to request jag token exchange

        disallowAuthorizedServicePrincipal(principal.getAuthorizedService(), "token exchange",
                caller, principalDomain);

        // based on the actor object we'll know if this is an impersonation
        // request or a delegation request.

        OAuth2Token actorToken = accessTokenRequest.getActorTokenObj();
        if (actorToken != null) {
            return processAccessTokenDelegationRequest(ctx, principal, actorToken, accessTokenRequest,
                    principalDomain, caller);
        } else {
            return processAccessTokenImpersonationRequest(ctx, principal, accessTokenRequest,
                    principalDomain, caller);
        }
    }

    String extractSpiffeIdFromToken(final OAuth2Token token) {
        if (token == null) {
            return null;
        }

        // Only ZTS-issued spiffe claims and JWT-SVID subject SPIFFE URIs are recognized.
        // Other identity-provider-specific SPIFFE claims are not propagated.
        final Object spiffeClaim = token.getClaim(IdToken.CLAIM_SPIFFE);
        if (spiffeClaim != null) {
            final String spiffeId = spiffeClaim.toString();
            if (!StringUtil.isEmpty(spiffeId) && spiffeId.startsWith(ZTSConsts.ZTS_CERT_SPIFFE_URI)) {
                return spiffeId;
            }
        }

        final String subject = token.getSubject();
        if (!StringUtil.isEmpty(subject) && subject.startsWith(ZTSConsts.ZTS_CERT_SPIFFE_URI)) {
            return subject;
        }

        return null;
    }

    AccessTokenResponse processAccessTokenImpersonationRequest(ResourceContext ctx, Principal principal,
            AccessTokenRequest accessTokenRequest, final String principalDomain, final String caller) {

        // in the impersonation request the subject token is issued with a specific
        // domain as the audience and the new audience is expected to be different
        // domain that's been authorized for impersonation. If there is no scope
        // specified, then we'll default to the same scope as the subject token
        // otherwise the new set of scopes must be a subset of the subject token scopes

        final String requestDomainName = accessTokenRequest.getAudience();
        validate(requestDomainName, TYPE_DOMAIN_NAME, principalDomain, caller);

        DataCache targetData = dataStore.getDataCache(requestDomainName);
        if  (targetData == null) {
            throw notFoundError("No such target domain: " + requestDomainName, caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        setRequestDomain(ctx, requestDomainName);

        OAuth2Token subjectToken = accessTokenRequest.getSubjectTokenObj();
        final String sourceDomainName = subjectToken.getAudience();
        DataCache sourceData = dataStore.getDataCache(sourceDomainName);
        if (sourceData == null) {
            throw notFoundError("No such source domain: " + sourceDomainName, caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // validate that the requested scopes are a subset of the subject token scopes

        String[] requestedRoles = tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        if (requestedRoles == null) {
            throw requestError("Invalid scope for token exchange", caller, requestDomainName, principalDomain);
        }

        // verify if the principal in the subject has access to the requested
        // roles in the target domain

        Set<String> roles = new HashSet<>();
        final String subjectPrincipal = subjectToken.getSubject();
        dataStore.getAccessibleRoles(targetData, requestDomainName, subjectPrincipal,
                requestedRoles, true, roles, false);

        // we return failure if we don't have access to any roles

        if (roles.isEmpty()) {
            throw forbiddenError(tokenErrorMessage(caller, subjectPrincipal, requestDomainName, requestedRoles),
                    caller, requestDomainName, principalDomain);
        }

        // now let's verify that our principal is authorized to carry
        // out impersonation from source to target domain

        final String resource = sourceDomainName + ":" + requestDomainName;
        if (!authorizer.access(ZTSConsts.ZTS_ACTION_TOKEN_SOURCE_EXCHANGE, resource, principal, null)) {
            throw forbiddenError("Principal not authorized for token impersonation from source domain",
                    caller, requestDomainName, principalDomain);
        }

        // make sure our principal is authorized to request a token
        // exchange for the given roles

        final String principalName = principal.getFullName();
        for (String role : roles) {
            if (!authorizer.access(ZTSConsts.ZTS_ACTION_TOKEN_TARGET_EXCHANGE,
                    requestDomainName + ":" + ResourceUtils.roleResourceName(sourceDomainName, role),
                    principal, null)) {
                LOGGER.error("processAccessTokenImpersonationRequest: access check failure for {} - {}:{}:role.{}",
                        principalName, requestDomainName, sourceDomainName, role);
                throw forbiddenError("Principal not authorized for token exchange for the requested role",
                        caller, requestDomainName, principalDomain);
            }
        }

        long iat = System.currentTimeMillis() / 1000;
        int tokenTimeout = determineTokenExchangeTimeout(targetData, roles, accessTokenRequest,
                iat, principalDomain, caller);

        AccessToken accessToken = new AccessToken();
        accessToken.setVersion(1);
        accessToken.setJwtId(UUID.randomUUID().toString());
        accessToken.setAudience(requestDomainName);
        accessToken.setClientId(principalName);
        accessToken.setIssueTime(iat);
        accessToken.setAuthTime(iat);
        accessToken.setExpiryTime(iat + tokenTimeout);
        accessToken.setUserId(principalName);
        accessToken.setSubject(subjectPrincipal);
        accessToken.setIssuer(issuerResolver.getAccessTokenIssuer(ctx.request(), accessTokenRequest.isUseOpenIDIssuer()));
        accessToken.setScope(new ArrayList<>(roles));
        accessToken.setPrincipalIssuer(principal.getIssuerIdentity());

        final String spiffeId = extractSpiffeIdFromToken(subjectToken);
        if (spiffeId != null) {
            verifySpiffeIdMatchesAthenzPrincipal(spiffeId, subjectToken.getSubject(),
                    caller, requestDomainName, principalDomain);
            accessToken.setCustomClaim(IdToken.CLAIM_SPIFFE, spiffeId);
        }

        setAccessTokenConfirmation(accessToken, principal, accessTokenRequest);

        ServerPrivateKey privateKey = getSignPrivateKey(accessTokenRequest.getKeyType());
        String accessJwts = accessToken.getSignedToken(privateKey.getKey(), privateKey.getId(), privateKey.getAlgorithm());

        return new AccessTokenResponse().setAccess_token(accessJwts)
                .setToken_type(accessTokenType(accessTokenRequest)).setExpires_in(tokenTimeout)
                .setScope(generateScopeResponse(roles, requestDomainName, false));
    }

    private void setAccessTokenConfirmation(AccessToken accessToken, Principal principal,
            AccessTokenRequest accessTokenRequest) {

        // if we have a certificate used for mTLS authentication then
        // we're going to bind the certificate to the access token

        X509Certificate cert = principal.getX509Certificate();
        if (cert != null) {
            accessToken.setConfirmX509CertHash(cert);
        }

        // if the client presented a valid DPoP proof then we're going to
        // bind the access token to the proof key as well. we keep the
        // certificate hash so existing mTLS resource servers continue to work

        final String jkt = accessTokenRequest.getDPoPJwkThumbprint();
        if (jkt != null) {
            accessToken.setConfirmJwkThumbprint(jkt);
        }

        // include the optional proxy principals if specified

        if (accessTokenRequest.getProxyPrincipalsSpiffeUris() != null) {
            accessToken.setConfirmProxyPrincipalSpiffeUris(accessTokenRequest.getProxyPrincipalsSpiffeUris());
        }
    }

    String[] tokenExchangeRequestedRoles(AccessTokenRequest accessTokenRequest, OAuth2Token subjectToken,
            final String requestDomainName) {

        // first let's extract our scope claim from the subject token
        // and convert that into a set

        Object scopeClaim = subjectToken.getClaim(AccessToken.CLAIM_SCOPE_STD);
        if (scopeClaim == null) {
            LOGGER.error("subject token does not contain the scope claim");
            return null;
        }

        final String sourceDomainName = subjectToken.getAudience();
        if (StringUtil.isEmpty(sourceDomainName)) {
            LOGGER.error("subject token does not contain a valid audience");
            return null;
        }
        final String scopeClaimStr = scopeClaim.toString().trim();
        if (scopeClaimStr.isEmpty()) {
            LOGGER.error("subject token does not contain any scope roles");
            return null;
        }
        Set<String> scopeRoles = new HashSet<>(Arrays.asList(scopeClaimStr.split("\\s+")));
        final String scope = accessTokenRequest.getScope();
        if (StringUtil.isEmpty(scope)) {
            String[] requestedRoles = getSubjectTokenRolesForDomain(scopeRoles, sourceDomainName,
                    requestDomainName);
            if (requestedRoles == null || requestedRoles.length == 0) {
                LOGGER.error("subject token does not contain any roles for requested domain {}", requestDomainName);
                return null;
            }
            return requestedRoles;
        }

        // if we have scope specified then we need to make sure it includes
        // roles from the requested target domain

        AccessTokenScope tokenScope = new AccessTokenScope(scope, null);
        if (!tokenScope.getDomainNames().contains(requestDomainName)) {
            LOGGER.error("token scope domains {} do not include requested domain {}",
                    tokenScope.getDomainNames(), requestDomainName);
            return null;
        }

        // and the scope roles must be a subset of the subject token roles.
        // Simple roles belong only to the subject token audience. Roles from
        // any other domain must be fully qualified in the subject token.

        String[] requestedRoles = tokenScope.getRoleNames(requestDomainName);
        if (requestedRoles == null) {
            requestedRoles = getSubjectTokenRolesForDomain(scopeRoles, sourceDomainName,
                    requestDomainName);
            if (requestedRoles == null || requestedRoles.length == 0) {
                LOGGER.error("subject token does not contain any roles for requested domain {}", requestDomainName);
                return null;
            }
            return requestedRoles;
        } else if (subjectTokenHasRequestedRoles(scopeRoles, sourceDomainName, requestDomainName,
                requestedRoles)) {
            return requestedRoles;
        } else {
            LOGGER.error("requested roles are not a subset of subject token roles");
            return null;
        }
    }

    boolean subjectTokenHasRequestedRoles(Set<String> subjectScopes, final String sourceDomainName,
            final String requestDomainName, String[] requestedRoles) {

        final boolean isSourceDomain = requestDomainName.equals(sourceDomainName);
        for (String requestedRole : requestedRoles) {
            if (subjectScopes.contains(ResourceUtils.roleResourceName(requestDomainName, requestedRole))) {
                continue;
            }
            if (isSourceDomain && subjectScopes.contains(requestedRole)) {
                continue;
            }
            return false;
        }
        return true;
    }

    String[] getSubjectTokenRolesForDomain(Set<String> subjectScopes, final String sourceDomainName,
            final String requestDomainName) {

        Set<String> requestedRoles = new HashSet<>();
        final String roleScopePrefix = requestDomainName + OAuthTokenScope.OBJECT_ROLE;
        final boolean isSourceDomain = requestDomainName.equals(sourceDomainName);
        for (String subjectScope : subjectScopes) {
            if (AccessTokenScope.OBJECT_OPENID.equals(subjectScope)) {
                continue;
            }
            if (subjectScope.startsWith(roleScopePrefix)) {
                String roleName = subjectScope.substring(roleScopePrefix.length());
                if (!roleName.isEmpty()) {
                    requestedRoles.add(roleName);
                }
            } else if (!subjectScope.contains(":") && isSourceDomain) {
                requestedRoles.add(subjectScope);
            }
        }
        return requestedRoles.toArray(new String[0]);
    }

    AccessTokenResponse processAccessTokenDelegationRequest(ResourceContext ctx, Principal principal,
            OAuth2Token actorToken, AccessTokenRequest accessTokenRequest, final String principalDomain,
            final String caller) {

        // if we have requested authenticated by another principal other than
        // the actor token principal then we'll just do a quick check here
        // to make sure the principals match

        if (!principal.getFullName().equals(actorToken.getSubject())) {
            throw forbiddenError("Request principal does not match actor token principal",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // the actor token authenticates the actor so a DPoP-bound actor token
        // is only accepted with a proof signed by the key it's bound to

        final String actorTokenJkt = actorToken.getConfirmJwkThumbprint();
        if (actorTokenJkt != null && !actorTokenJkt.equals(accessTokenRequest.getDPoPJwkThumbprint())) {
            throw forbiddenError("DPoP proof key does not match actor token cnf.jkt",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // Optional actor parameter means: issue this delegated AT with may_act
        // so that the next actor can perform another delegated token exchange.
        final String actor = accessTokenRequest.getActor();
        if (actor != null) {
            validate(actor, TYPE_SERVICE_NAME, principalDomain, caller);
        }

        // in the delegation request the subject token is issued with a specific
        // domain as the audience and the new audience is expected to be different
        // domain that's been authorized for delegation. If there is no scope
        // specified, then we'll default to the same scope as the subject token
        // otherwise the new set of scopes must be a subset of the subject token scopes

        final String requestDomainName = accessTokenRequest.getAudience();
        validate(requestDomainName, TYPE_DOMAIN_NAME, principalDomain, caller);

        DataCache targetData = dataStore.getDataCache(requestDomainName);
        if  (targetData == null) {
            throw notFoundError("No such target domain: " + requestDomainName, caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        setRequestDomain(ctx, requestDomainName);

        OAuth2Token subjectToken = accessTokenRequest.getSubjectTokenObj();
        final String sourceDomainName = subjectToken.getAudience();
        DataCache sourceData = dataStore.getDataCache(sourceDomainName);
        if (sourceData == null) {
            throw notFoundError("No such source domain: " + sourceDomainName, caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // validate that the requested scopes are a subset of the subject token scopes

        String[] requestedRoles = tokenExchangeRequestedRoles(accessTokenRequest, subjectToken, requestDomainName);
        if (requestedRoles == null) {
            throw requestError("Invalid scope for token exchange", caller, requestDomainName, principalDomain);
        }

        // verify if the principal in the subject has access to the requested
        // roles in the target domain

        Set<String> roles = new HashSet<>();
        final String subjectPrincipal = subjectToken.getSubject();
        dataStore.getAccessibleRoles(targetData, requestDomainName, subjectPrincipal,
                requestedRoles, true, roles, false);

        // we return failure if we don't have access to any roles

        if (roles.isEmpty()) {
            throw forbiddenError(tokenErrorMessage(caller, subjectPrincipal, requestDomainName, requestedRoles),
                    caller, requestDomainName, principalDomain);
        }

        // make sure our principal is authorized to request a token
        // exchange for the given roles

        final String principalName = principal.getFullName();
        for (String role : roles) {
            if (!authorizer.access(ZTSConsts.ZTS_ACTION_TOKEN_TARGET_EXCHANGE,
                    requestDomainName + ":" + ResourceUtils.roleResourceName(sourceDomainName, role),
                    principal, null)) {
                LOGGER.error("processAccessTokenDelegationRequest: access check failure for {} - {}:{}:role.{}",
                        principalName, requestDomainName, sourceDomainName, role);
                throw forbiddenError("Principal not authorized for token exchange for the requested role",
                        caller, requestDomainName, principalDomain);
            }
        }

        long iat = System.currentTimeMillis() / 1000;
        int tokenTimeout = determineTokenExchangeTimeout(targetData, roles, accessTokenRequest,
                iat, principalDomain, caller);

        AccessToken accessToken = new AccessToken();
        accessToken.setVersion(1);
        accessToken.setJwtId(UUID.randomUUID().toString());
        accessToken.setAudience(requestDomainName);
        accessToken.setClientId(principalName);
        accessToken.setIssueTime(iat);
        accessToken.setAuthTime(iat);
        accessToken.setExpiryTime(iat + tokenTimeout);
        accessToken.setUserId(principalName);
        accessToken.setSubject(subjectPrincipal);
        accessToken.setIssuer(issuerResolver.getAccessTokenIssuer(ctx.request(), accessTokenRequest.isUseOpenIDIssuer()));
        accessToken.setScope(new ArrayList<>(roles));
        accessToken.setPrincipalIssuer(principal.getIssuerIdentity());

        if (actor != null) {
            // may_act: The service principal that will be delegated the authority
            accessToken.setMayActEntry(AccessToken.CLAIM_SUBJECT, actor);
        }

        final String spiffeId = extractSpiffeIdFromToken(subjectToken);
        if (spiffeId != null) {
            verifySpiffeIdMatchesAthenzPrincipal(spiffeId, subjectToken.getSubject(),
                    caller, requestDomainName, principalDomain);
            accessToken.setCustomClaim(IdToken.CLAIM_SPIFFE, spiffeId);
        }

        // include the act claim in our response. we're going to use
        // the act claim from the original token and then add our new
        // actor on top of it

        LinkedHashMap<String, Object> subjectActClaim = subjectToken.getAct();
        LinkedHashMap<String, Object> actClaim = new LinkedHashMap<>();
        actClaim.put(OAuth2Token.CLAIM_SUBJECT, actorToken.getSubject());
        if (subjectActClaim != null) {
            actClaim.put(OAuth2Token.CLAIM_ACT, subjectActClaim);
        }
        accessToken.setAct(actClaim);

        setAccessTokenConfirmation(accessToken, principal, accessTokenRequest);

        ServerPrivateKey privateKey = getSignPrivateKey(accessTokenRequest.getKeyType());
        String accessJwts = accessToken.getSignedToken(privateKey.getKey(), privateKey.getId(), privateKey.getAlgorithm());

        return new AccessTokenResponse().setAccess_token(accessJwts)
                .setToken_type(accessTokenType(accessTokenRequest)).setExpires_in(tokenTimeout)
                .setScope(generateScopeResponse(roles, requestDomainName, false));
    }

    String generateScopeResponse(Set<String> roles, final String domainName, boolean openIdScope) {

        StringBuilder sb = new StringBuilder();
        for (String role : roles) {
            sb.append(domainName).append(OAuthTokenScope.OBJECT_ROLE).append(role).append(" ");
        }

        // either remove the trailing id or add the openid scope if requested

        if (openIdScope) {
            sb.append(AccessTokenScope.OBJECT_OPENID);
        } else {
            if (sb.length() > 0) {
                sb.setLength(sb.length() - 1); // remove last space
            }
        }

        return sb.toString();
    }

    List<String> generateAccessTokenScopeList(Map<String, Set<String>> rolesByDomain, final String audienceDomainName) {

        List<String> scopes = new ArrayList<>();
        for (String domainName : new TreeSet<>(rolesByDomain.keySet())) {
            final boolean isAudienceDomain = domainName.equals(audienceDomainName);
            for (String role : new TreeSet<>(rolesByDomain.get(domainName))) {
                if (isAudienceDomain) {
                    scopes.add(role);
                } else {
                    scopes.add(domainName + OAuthTokenScope.OBJECT_ROLE + role);
                }
            }
        }
        return scopes;
    }

    String generateScopeResponse(List<String> scopes, boolean openIdScope) {

        StringBuilder sb = new StringBuilder(String.join(" ", scopes));
        if (openIdScope) {
            if (sb.length() > 0) {
                sb.append(" ");
            }
            sb.append(AccessTokenScope.OBJECT_OPENID);
        }
        return sb.toString();
    }

    AccessTokenResponse processIdTokenExchangeRequest(ResourceContext ctx, Principal principal,
            AccessTokenRequest accessTokenRequest, final String principalDomain, final String caller) {

        // authorized service principal is not allowed to request id tokens

        disallowAuthorizedServicePrincipal(principal.getAuthorizedService(), "id token exchange request",
                caller, principalDomain);

        // validate principal object to make sure we're not processing a role identity,
        // and instead we require a service identity

        validatePrincipalNotRoleIdentity(principal, caller);

        // the audience is used as the client id of the generated id token
        // so it must be a valid service name (same requirement as the
        // client_id argument in the id token endpoint). this also makes
        // sure a caller cannot include a role/group reference in the
        // audience (e.g. domain.service:role) which would otherwise be
        // indistinguishable from the audience generated by the server
        // for a genuine role member when role_in_aud_claim is requested

        final String audience = accessTokenRequest.getAudience();
        validate(audience, TYPE_SERVICE_NAME, principalDomain, caller);

        // extract the domain name from the audience field

        final String domainName = AthenzUtils.extractPrincipalDomainName(audience);
        if (domainName == null) {
            throw requestError("Invalid client id", caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // first retrieve our domain data object from the cache

        if (dataStore.getDataCache(domainName) == null) {
            throw notFoundError("No such domain: " + domainName, caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        setRequestDomain(ctx, domainName);

        // get our principal name for simpler access

        String principalName = principal.getFullName();

        // our subject token is required for id token exchange and has been validated
        // already during the request object creation

        OAuth2Token subjectToken = accessTokenRequest.getSubjectTokenObj();

        // the audience of the subject token must be our client id which
        // in our case is the principal name. However, if the token was issued
        // by an external identity provider, it will be issued to the client id
        // which should be configured as the client id for our service

        TokenExchangeIdentityProvider identityProvider = providerConfigManager.getProvider(subjectToken.getIssuer());
        if (!principalName.equals(subjectToken.getAudience())) {
            final String clientId = dataStore.getServiceClientId(principal.getDomain(), principalName);
            final String tokenAudience = identityProvider == null ? subjectToken.getAudience() :
                    identityProvider.getTokenAudience(subjectToken);
            if (clientId == null || !clientId.equals(tokenAudience)) {
                LOGGER.error("The subject token does not have expected audience: {}/{}", principalName,
                        tokenAudience);
                throw requestError("Invalid subject token audience", caller, domainName,
                        principalDomain);
            }
        }

        // if the token was issued by ZTS then the identity is the subject
        // otherwise, we need to extract the identity from the token
        // using our external provider identity class if one is configured

        final String subjectIdentity = (identityProvider == null) ? subjectToken.getSubject() :
                identityProvider.getTokenIdentity(subjectToken);
        if (StringUtil.isEmpty(subjectIdentity)) {
            LOGGER.error("processIdTokenExchangeRequest: unable to extract subject identity from token");
            throw requestError("Invalid subject token - missing subject", caller, domainName,
                    principalDomain);
        }

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("processIdTokenExchangeRequest(principal: {}, subject token identity: {}, scope: {}",
                    principalName, subjectIdentity, accessTokenRequest.getScope());
        }

        // validate that principal is authorized for id token exchange in the given domain.

        final String principalResource = domainName + ":principal." + subjectIdentity;
        if (!authorizer.access(ZTSConsts.ZTS_ACTION_ID_TOKEN_EXCHANGE, principalResource, principal, null)) {
            LOGGER.error("access check failure:({}, {}, {})", ZTSConsts.ZTS_ACTION_ID_TOKEN_EXCHANGE,
                    principalResource, principal);
            throw forbiddenError("Principal not authorized for id token exchange",
                    caller, domainName, principalDomain);
        }

        // our scopes are space separated list of values. Any groups
        // scopes are preferred over any role scopes

        IdTokenScope tokenScope = new IdTokenScope(accessTokenRequest.getScope());

        // extract our list of groups for the id token

        List<String> idTokenGroups = processIdTokenRoles(subjectIdentity, tokenScope, domainName, true,
                false, principalDomain, caller);

        // make sure our subject principal is authorized to request an id token
        // exchange for the given roles. if the subject has no roles in the
        // domain, then we'll issue the id token without the groups claim

        Principal subjectPrincipal = createPrincipalForName(subjectIdentity, principalDomain, caller);
        if (idTokenGroups != null) {
            for (String idTokenGroup : idTokenGroups) {
                if (!authorizer.access(ZTSConsts.ZTS_ACTION_ID_TOKEN_EXCHANGE, idTokenGroup, subjectPrincipal, null)) {
                    LOGGER.error("access check failure:({}, {}, {})", ZTSConsts.ZTS_ACTION_ID_TOKEN_EXCHANGE,
                            idTokenGroup, subjectPrincipal);
                    throw forbiddenError("Principal not authorized for token exchange for the requested role",
                            caller, domainName, principalDomain);
                }
            }
        }

        long iat = System.currentTimeMillis() / 1000;

        IdToken idToken = new IdToken();
        idToken.setVersion(1);
        idToken.setAudience(getIdTokenAudience(audience, accessTokenRequest.isRoleInAudClaim(), idTokenGroups));
        idToken.setSubject(subjectIdentity);
        idToken.setIssuer(issuerResolver.getIDTokenIssuer(ctx.request(), null));
        idToken.setNonce(Crypto.randomSalt());
        idToken.setGroups(idTokenGroups);
        idToken.setIssueTime(iat);
        idToken.setAuthTime(iat);
        idToken.setPrincipalIssuer(principal.getIssuerIdentity());

        final String spiffeId = extractSpiffeIdFromToken(subjectToken);
        if (spiffeId != null) {
            // If we're copying SPIFFE claim into the requested ID token, verify it maps
            // to the token subject to prevent mismatched SPIFFE identities.
            verifySpiffeIdMatchesAthenzPrincipal(spiffeId, subjectIdentity, caller, domainName, principalDomain);
            idToken.setSpiffe(spiffeId);
        }

        // for user principals we're going to use the default 1 hour while for
        // service principals 12 hours as the max timeout, unless the client
        // is explicitly asking for something smaller.

        int tokenTimeout = determineOIDCIdTokenTimeout(principalDomain, subjectPrincipal.getFullName(), null);
        idToken.setExpiryTime(iat + tokenTimeout);

        ServerPrivateKey signPrivateKey = getSignPrivateKey(accessTokenRequest.getKeyType());
        final String signedIdToken = idToken.getSignedToken(signPrivateKey.getKey(), signPrivateKey.getId(),
                signPrivateKey.getAlgorithm());

        return new AccessTokenResponse().setId_token(signedIdToken).setToken_type(OAUTH_BEARER_TOKEN)
                .setIssued_token_type(ZTSConsts.OAUTH_TOKEN_TYPE_ID).setExpires_in(tokenTimeout);
    }

    void verifySpiffeIdMatchesAthenzPrincipal(final String spiffeId, final String principalName,
            final String caller, final String domainName, final String principalDomain) {

        if (StringUtil.isEmpty(spiffeId) || StringUtil.isEmpty(principalName)) {
            return;
        }

        // if the principal itself is a spiffe uri (jwt-svid spiffe-subject) then it must match exactly
        if (principalName.startsWith(ZTSConsts.ZTS_CERT_SPIFFE_URI)) {
            if (!spiffeId.equals(principalName)) {
                throw requestError("SPIFFE ID does not match authenticated principal",
                        caller, domainName, principalDomain);
            }
            return;
        }

        final String principalSpiffeDomain = AthenzUtils.extractPrincipalDomainName(principalName);
        final String principalSpiffeService = AthenzUtils.extractPrincipalServiceName(principalName);
        if (principalSpiffeDomain == null || principalSpiffeService == null) {
            throw requestError("Invalid principal name for SPIFFE validation: " + principalName,
                    caller, domainName, principalDomain);
        }

        if (!spiffeUriManager.validateServiceCertUri(spiffeId, principalSpiffeDomain, principalSpiffeService, null)) {
            throw requestError("SPIFFE ID does not match authenticated principal",
                    caller, domainName, principalDomain);
        }
    }

    AccessTokenResponse processJAGTokenIssueRequest(ResourceContext ctx, Principal principal,
                AccessTokenRequest accessTokenRequest, final String principalDomain, final String caller) {

        // authorized service principal is not allowed to request jag tokens

        disallowAuthorizedServicePrincipal(principal.getAuthorizedService(), "jag request",
                caller, principalDomain);

        // the audience is caller specified, but it must not be in the form
        // of a role/group reference since that value would be indistinguishable
        // from the audience generated by the server for a genuine role member
        // when role_in_aud_claim is requested

        validateTokenAudienceNotRoleOrGroup(accessTokenRequest.getAudience(), principalDomain, caller);

        // get our principal name for simpler access

        String principalName = principal.getFullName();

        // our subject token is required for jag token exchange
        // and has been validated already during the request object
        // creation

        OAuth2Token subjectToken = accessTokenRequest.getSubjectTokenObj();

        // the audience of the subject token must be our client id which
        // in our case is the principal name. However, if the token was issued
        // by an external identity provider, it will be issued to the client id
        // which should be configured as the client id for our service

        TokenExchangeIdentityProvider identityProvider = providerConfigManager.getProvider(subjectToken.getIssuer());
        if (!principalName.equals(subjectToken.getAudience())) {
            final String clientId = dataStore.getServiceClientId(principal.getDomain(), principalName);
            final String tokenAudience = identityProvider == null ? subjectToken.getAudience() :
                    identityProvider.getTokenAudience(subjectToken);
            if ((clientId == null || !clientId.equals(tokenAudience)) &&
                    !isAuthenticatedUserSubjectToken(principal, tokenAudience, subjectToken, identityProvider)) {
                LOGGER.error("The subject token does not have expected audience: {}/{}", principalName,
                        tokenAudience);
                throw requestError("Invalid subject token audience", caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN,
                        principalDomain);
            }
        }

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("processJAGTokenIssueRequest(principal: {}, scope: {}, client: {}", principalName,
                    accessTokenRequest.getScope(), subjectToken.getSubject());
        }

        // our scopes are space separated list of values

        AccessTokenScope tokenScope = new AccessTokenScope(accessTokenRequest.getScope(), principalDomain);

        // before using any of our values let's validate that they
        // match our schema

        final Set<String> scopeDomainNames = tokenScope.getDomainNames();
        final String requestDomainName = scopeDomainNames.iterator().next();
        setRequestDomain(ctx, requestDomainName);

        // if the token was issued by ZTS then the identity is the subject
        // otherwise, we need to extract the identity from the token
        // using our external provider identity class if one is configured

        final String subjectIdentity = (identityProvider == null) ? subjectToken.getSubject() :
                identityProvider.getTokenIdentity(subjectToken);
        if (StringUtil.isEmpty(subjectIdentity)) {
            LOGGER.error("processJAGTokenIssueRequest: unable to extract subject identity from token");
            throw requestError("Invalid subject token - missing subject", caller, requestDomainName, principalDomain);
        }

        Map<String, Set<String>> subjectRolesByDomain = new HashMap<>();
        int tokenTimeout = Integer.MAX_VALUE;
        for (String domainName : scopeDomainNames) {

            validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);

            String[] requestedRoles = tokenScope.getRoleNames(domainName);
            if (requestedRoles == null) {
                throw requestError("Scope value does not contain any roles", caller, domainName, principalDomain);
            }

            for (String requestedRole : requestedRoles) {
                validate(requestedRole, TYPE_ENTITY_NAME, principalDomain, caller);
            }

            // first retrieve our domain data object from the cache

            DataCache data = dataStore.getDataCache(domainName);
            if (data == null) {
                setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
                throw notFoundError("No such domain: " + domainName, caller,
                        ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
            }

            Set<String> subjectRoles = new HashSet<>();
            dataStore.getAccessibleRoles(data, domainName, subjectIdentity, requestedRoles, true,
                    subjectRoles, false);

            // we return failure if we don't have access to any roles

            if (subjectRoles.isEmpty()) {
                throw forbiddenError(tokenErrorMessage(caller, subjectIdentity, domainName, requestedRoles),
                        caller, domainName, principalDomain);
            }

            // make sure our principal is authorized to request a jag token
            // exchange for the roles granted to the subject

            for (String subjectRole : subjectRoles) {
                if (!authorizer.access(ZTSConsts.ZTS_ACTION_JAG_EXCHANGE,
                        ResourceUtils.roleResourceName(domainName, subjectRole), principal, null)) {
                    LOGGER.error("processJAGTokenIssueRequest: access check failure for {} - {}:role.{}",
                            principalName, domainName, subjectRole);
                    throw forbiddenError("Principal not authorized for token exchange for the requested role",
                            caller, domainName, principalDomain);
                }
            }

            subjectRolesByDomain.put(domainName, subjectRoles);
            int domainTokenTimeout = determineTokenTimeout(data, subjectRoles, null,
                    accessTokenRequest.getExpiryTime());
            tokenTimeout = Math.min(tokenTimeout, domainTokenTimeout);
        }

        List<String> roleList = generateAccessTokenScopeList(subjectRolesByDomain, null);
        long iat = System.currentTimeMillis() / 1000;

        AccessToken accessToken = new AccessToken();
        accessToken.setVersion(1);
        accessToken.setJwtId(UUID.randomUUID().toString());
        accessToken.setAudience(accessTokenRequest.getAudience());
        accessToken.setClientId(principalName);
        accessToken.setIssueTime(iat);
        accessToken.setAuthTime(iat);
        accessToken.setExpiryTime(iat + tokenTimeout);
        accessToken.setSubject(subjectIdentity);
        accessToken.setIssuer(issuerResolver.getAccessTokenIssuer(ctx.request(), true));
        accessToken.setScope(roleList);
        accessToken.setResource(accessTokenRequest.getResource());
        accessToken.setPrincipalIssuer(principal.getIssuerIdentity());

        // include any exchange claims if configured for the provider

        if (identityProvider != null && identityProvider.getTokenExchangeClaims() != null) {
            for (String claim : identityProvider.getTokenExchangeClaims()) {
                accessToken.setCustomClaim(claim, subjectToken.getClaim(claim));
            }
        }

        ServerPrivateKey privateKey = getSignPrivateKey(accessTokenRequest.getKeyType());
        String accessJwts = accessToken.getSignedToken(privateKey.getKey(), privateKey.getId(),
                privateKey.getAlgorithm(), AccessToken.HDR_TOKEN_JAG);

        setJAGAccessLogData(ctx, accessTokenRequest, principal, subjectIdentity, accessToken.getJwtId());

        return new AccessTokenResponse().setAccess_token(accessJwts).setToken_type(OAUTH_NA_TOKEN)
                .setIssued_token_type(OAUTH_JAG_TOKEN).setExpires_in(tokenTimeout)
                .setScope(generateScopeResponse(roleList, false));
    }

    boolean isAuthenticatedUserSubjectToken(Principal principal, String tokenAudience, OAuth2Token subjectToken,
            TokenExchangeIdentityProvider identityProvider) {

        // Public clients cannot authenticate with a service certificate. This is
        // required for local agent executions where Copper Argos cannot practically
        // issue or distribute a workload X.509 certificate because the agent runs as
        // a user-controlled native application rather than as a provider-attested
        // workload. For that case, allow a user certificate to bind the request to
        // an ID token whose subject is the same Athenz user, even when the token
        // audience is the public client instead of the authenticated principal name.

        if (principal == null || principal.getX509Certificate() == null ||
                !userDomain.equals(principal.getDomain())) {
            return false;
        }

        if (StringUtil.isEmpty(tokenAudience)) {
            return false;
        }

        final String subjectIdentity = identityProvider == null ? subjectToken.getSubject() :
                identityProvider.getTokenIdentity(subjectToken);
        return principal.getFullName().equals(subjectIdentity);
    }

    AccessTokenResponse processJAGTokenExchangeRequest(ResourceContext ctx, Principal principal,
            AccessTokenRequest accessTokenRequest, final String clientPrincipalDomain, final String caller) {

        // authorized service principal is not allowed to request jag token exchange

        disallowAuthorizedServicePrincipal(principal.getAuthorizedService(), "jag token exchange",
                caller, clientPrincipalDomain);

        // our jag token is required for jag token requests and has been validated
        // already during the request object creation

        AccessToken jagToken = accessTokenRequest.getJagTokenObj();

        // next we need to validate that the aud claim MUST match
        // our server oidc/oauth issuer value

        final String jagAudience = jagToken.getAudience();
        if (!issuerResolver.isOauth2Issuer(jagAudience)) {
            LOGGER.error("Invalid jag assertion aud claim: {}", jagAudience);
            throw requestError("Unknown jag assertion audience", caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, clientPrincipalDomain);
        }

        // finally we need to validate that the client_id claim MUST identify
        // the same client as the client authentication in the request. If the jag
        // token is issued from a different Identity Provider, then the client_id
        // would be the client identifier assigned by that IdP. However, in our
        // case the client is authenticated directly by Athenz so we need to
        // also check if the client id registered for that service matches
        // the client id in the jag token

        final String clientPrincipalName = principal.getFullName();
        if (!clientPrincipalName.equals(jagToken.getClientId())) {

            // extract the client-id for the service if one is defined

            final String clientId = dataStore.getServiceClientId(clientPrincipalDomain, clientPrincipalName);
            if (clientId == null || !clientId.equals(jagToken.getClientId())) {
                LOGGER.error("Invalid jag assertion client_id claim: {}, clientPrincipalDomain {}, clientPrincipalName {}, clientId {}",
                    jagToken.getClientId(), clientPrincipalDomain, clientPrincipalName, clientId);
                throw requestError("Invalid jag assertion client_id", caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, clientPrincipalDomain);
            }
        }

        // now we need to validate the requested actor parameter. In the context
        // of OAuth 2.0 Token Exchange (RFC 8693), if the actor is not defined,
        // the exchange is treated as an impersonation request. In an impersonation
        // flow, the client simply assumes the identity of the subject, so no
        // explicit actor validation or delegation checks are required. However,
        // if an actor is specified, it indicates a delegation request where the
        // actor represents the next service in the chain that will be granted
        // the 'may_act' authority. For delegation, we must ensure the actor
        // conforms to our standard Athenz service identity format. Furthermore,
        // to securely establish this chain and populate the 'act' and 'may_act'
        // claims, we strictly require the current requesting client to be
        // strongly authenticated via mTLS (X.509 certificate).

        final String actor = accessTokenRequest.getActor();
        if (actor != null) {
            validate(actor, TYPE_SERVICE_NAME, clientPrincipalDomain, caller);

            if (principal.getX509Certificate() == null) {
                throw forbiddenError("Actor parameter requires X.509 authenticated principal",
                        caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, clientPrincipalDomain);
            }
        }

        // now we need to validate the scope value
        //
        // Mandatory Scope: While RFC 7523 defines the 'scope' parameter as
        //    optional for JAG token, Athenz strictly requires it to determine which Athenz role
        //    the issued Access Token should represent.
        //
        // Downscoping: Per RFC 7521, if a requested 'scope' is included in the
        //    exchange request, it MUST be equal to or less than the scope originally
        //    granted to the given ID-JAG token. The authorization server (Athenz) MUST limit
        //    the scope of the issued access token to be a subset of the original scope.

        String scopeStd = jagToken.getScopeStd();
        if (StringUtil.isBlank(scopeStd)) {
            LOGGER.error("Invalid jag assertion - missing scope");
            throw requestError("Invalid jag assertion - missing scope", caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, clientPrincipalDomain);
        }
        String requestedScope = accessTokenRequest.getScope();
        if (!StringUtil.isBlank(requestedScope)) {
            final String trimmedRequestedScope = requestedScope.trim();
            final Set<String> requestedSet = new LinkedHashSet<>(Arrays.asList(trimmedRequestedScope.split("\\s+")));
            final Set<String> assertionSet = new LinkedHashSet<>(Arrays.asList(scopeStd.split("\\s+")));

            if (!assertionSet.containsAll(requestedSet)) {
                LOGGER.error("Requested scope is not a subset of assertion scope. Requested: {}, Assertion: {}", requestedSet, assertionSet);
                throw requestError("Invalid request: requested scope is not a subset of assertion scope",
                        caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, clientPrincipalDomain);
            }

            // The authorization server MUST limit the scope of the issued access token
            // to be equal to or less than the scope originally granted.
            scopeStd = String.join(" ", requestedSet);
        }

        // get our principal name for simpler access. with jag token that is specified
        // as the subject in the token and not the principal who was authenticated
        // to make the request (that is the client id)

        TokenExchangeIdentityProvider identityProvider = providerConfigManager.getProvider(jagToken.getIssuer());
        String principalName = (identityProvider == null) ? jagToken.getSubject() :
                identityProvider.getTokenIdentity(jagToken);
        if (StringUtil.isEmpty(principalName)) {
            LOGGER.error("Invalid jag assertion - missing subject");
            throw requestError("Invalid jag assertion - missing subject", caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, clientPrincipalDomain);
        }

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("processAccessTokenJAGRequest(principal: {}, assertionScope: {}, requestedScope: {}, scope: {})",
                principalName, jagToken.getScopeStd(), requestedScope, scopeStd);
        }

        // our scopes are space separated list of values

        final String principalDomain = AthenzUtils.extractPrincipalDomainName(principalName);
        AccessTokenScope tokenScope = new AccessTokenScope(scopeStd, principalDomain);

        // before using any of our values let's validate that they
        // match our schema

        Set<String> scopeDomainNames = tokenScope.getDomainNames();
        final String requestAudience = accessTokenRequest.getAudience();
        if (scopeDomainNames.size() > 1 && StringUtil.isEmpty(requestAudience)) {
            throw requestError("Multiple scope domains require an audience", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        final String domainName = scopeDomainNames.size() == 1 ? tokenScope.getDomainName() :
                requestAudience.toLowerCase();
        setRequestDomain(ctx, domainName);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        if (!scopeDomainNames.contains(domainName)) {
            throw requestError("Audience domain must be one of the scope domains", caller,
                    domainName, principalDomain);
        }

        Map<String, Set<String>> rolesByDomain = new HashMap<>();
        int tokenTimeout = Integer.MAX_VALUE;
        boolean scopeAdjusted = false;
        for (String scopeDomainName : scopeDomainNames) {

            validate(scopeDomainName, TYPE_DOMAIN_NAME, principalDomain, caller);

            String[] requestedRoles = tokenScope.getRoleNames(scopeDomainName);
            if (requestedRoles != null) {
                for (String requestedRole : requestedRoles) {
                    validate(requestedRole, TYPE_ENTITY_NAME, principalDomain, caller);
                }
            }

            // first retrieve our domain data object from the cache

            DataCache data = dataStore.getDataCache(scopeDomainName);
            if (data == null) {
                setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
                throw notFoundError("No such domain: " + scopeDomainName, caller,
                        ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
            }

            // process our request and retrieve the roles for the principal

            Set<String> roles = new HashSet<>();
            dataStore.getAccessibleRoles(data, scopeDomainName, principalName, requestedRoles, true,
                    roles, false);

            // we return failure if we don't have access to any roles

            if (roles.isEmpty()) {
                throw forbiddenError(tokenErrorMessage(caller, principalName, scopeDomainName, requestedRoles),
                        caller, scopeDomainName, principalDomain);
            }

            rolesByDomain.put(scopeDomainName, roles);
            int domainTokenTimeout = determineTokenTimeout(data, roles, null,
                    userDomain.equals(principalDomain) ? jagTokenUserMaxTimeout : jagTokenServiceMaxTimeout);
            tokenTimeout = Math.min(tokenTimeout, domainTokenTimeout);
            if (tokenScope.sendScopeResponse() || requestedRoles != null && requestedRoles.length != roles.size()) {
                scopeAdjusted = true;
            }
        }

        // jag tokens are typically issued for a very short period
        // so we can't base our expiry on the jag token expiry
        // instead, we need to decide how long to issue an token for

        long iat = System.currentTimeMillis() / 1000;

        // if the client has specified an audience, we'll honor it only
        // if the full arn is enabled, otherwise we'll just use the
        // role's domainName as audience as required

        List<String> roleList = generateAccessTokenScopeList(rolesByDomain,
                accessTokenRequest.isFullArn() ? null : domainName);
        String audience;

        // if we're asked to include role name in the audience claim then
        // first we should have the full arn requested as well and
        // our audience value must be a service identity

        if (accessTokenRequest.isRoleInAudClaim() && accessTokenRequest.isFullArn() && roleList.size() == 1) {
            validate(requestAudience, TYPE_SERVICE_NAME, principalDomain, caller);
            audience = requestAudience + ":" + roleList.get(0);
        } else if (accessTokenRequest.isFullArn() && !StringUtil.isEmpty(requestAudience)) {
            // the audience is caller specified, but it must not be in the form
            // of a role/group reference since that value would be indistinguishable
            // from the audience generated by the server for a genuine role member
            validateTokenAudienceNotRoleOrGroup(requestAudience, principalDomain, caller);
            audience = requestAudience;
        } else {
            audience = domainName;
        }

        AccessToken accessToken = new AccessToken();
        accessToken.setVersion(1);
        accessToken.setJwtId(UUID.randomUUID().toString());
        accessToken.setAudience(audience);
        accessToken.setClientId(clientPrincipalName);
        accessToken.setIssueTime(iat);
        accessToken.setAuthTime(iat);
        accessToken.setExpiryTime(iat + tokenTimeout);
        accessToken.setUserId(principalName);
        accessToken.setSubject(principalName);
        accessToken.setIssuer(issuerResolver.getAccessTokenIssuer(ctx.request(), accessTokenRequest.isUseOpenIDIssuer()));
        accessToken.setScope(roleList);
        accessToken.setPrincipalIssuer(principal.getIssuerIdentity());

        if (actor != null) {
            // may_act: The service principal that will be delegated the authority
            accessToken.setMayActEntry(AccessToken.CLAIM_SUBJECT, actor);

            // act: current authenticated client acting on behalf of the subject
            accessToken.setActEntry(AccessToken.CLAIM_SUBJECT, clientPrincipalName);
        }

        if (identityProvider != null && identityProvider.getTokenExchangeClaims() != null) {
            for (String claim : identityProvider.getTokenExchangeClaims()) {

                // if we're asked for the group claim, we're going to copy
                // our scp attribute as groups

                if (IdToken.CLAIM_GROUPS.equals(claim)) {
                    accessToken.setCustomClaim(claim, accessToken.getScope());
                } else {
                    accessToken.setCustomClaim(claim, jagToken.getClaim(claim));
                }
            }
        }

        setAccessTokenConfirmation(accessToken, principal, accessTokenRequest);

        ServerPrivateKey privateKey = getSignPrivateKey(accessTokenRequest.getKeyType());
        String accessJwts = accessToken.getSignedToken(privateKey.getKey(), privateKey.getId(), privateKey.getAlgorithm());

        setJAGAccessLogData(ctx, accessTokenRequest, principal, principalName, accessToken.getJwtId());

        AccessTokenResponse response = new AccessTokenResponse().setAccess_token(accessJwts)
                .setToken_type(accessTokenType(accessTokenRequest)).setExpires_in(tokenTimeout);

        // if either we were asked for full domain roles or the requested list of roles
        // does not match the returned list of roles then we need to return the updated
        // set of scopes

        if (scopeAdjusted || scopeDomainNames.size() > 1) {
            if (scopeDomainNames.size() == 1) {
                response.setScope(generateScopeResponse(rolesByDomain.get(domainName), domainName, false));
            } else {
                response.setScope(generateScopeResponse(roleList, false));
            }
        }

        return response;
    }

    AccessTokenResponse processAccessTokenStandardRequest(ResourceContext ctx, Principal principal,
            AccessTokenRequest accessTokenRequest, final String principalDomain, final String caller) {

        // get our principal name for simpler access

        String principalName = principal.getFullName();

        // if we have an actor specified then we need to validate that it's
        // a valid principal name

        final String actor = accessTokenRequest.getActor();
        if (actor != null) {
            validate(actor, TYPE_SERVICE_NAME, principalDomain, caller);
        }

        // if we have a proxy for principal value then we need to validate
        // that the principal is authorized for such operations

        validateProxyForPrincipalValue(accessTokenRequest.getProxyForPrincipal(), principalName,
                principalDomain, caller);

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("processAccessTokenStandardRequest(principal: {}, grant-type: {}, scope: {}, expires-in: {}, proxy-for-principal: {})",
                    principalName, accessTokenRequest.getGrantType(), accessTokenRequest.getScope(),
                    accessTokenRequest.getExpiryTime(), accessTokenRequest.getProxyForPrincipal());
        }

        // our scopes are space separated list of values

        AccessTokenScope tokenScope = new AccessTokenScope(accessTokenRequest.getScope(), principalDomain);

        // before using any of our values let's validate that they
        // match our schema

        Set<String> scopeDomainNames = tokenScope.getDomainNames();
        if (scopeDomainNames.size() > 1 && StringUtil.isEmpty(accessTokenRequest.getAudience())) {
            throw requestError("Multiple scope domains require an audience", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        final String domainName = StringUtil.isEmpty(accessTokenRequest.getAudience()) ?
                tokenScope.getDomainName() : accessTokenRequest.getAudience().toLowerCase();
        setRequestDomain(ctx, domainName);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        if (!scopeDomainNames.contains(domainName)) {
            throw requestError("Audience domain must be one of the scope domains", caller,
                    domainName, principalDomain);
        }

        DataCache audienceData = dataStore.getDataCache(domainName);
        if (audienceData == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("No such domain: " + domainName, caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        if (!StringUtil.isEmpty(accessTokenRequest.getAuthzDetails()) && scopeDomainNames.size() > 1) {
            throw requestError("Authorization details cannot be requested for multiple domains", caller,
                    domainName, principalDomain);
        }

        // if we're given authorization details to be included in the
        // token then we must have only role requested and we need
        // to make sure the requested fields are valid according
        // to our configured authorization details entity for the role

        String proxyUser = null;
        final String requestPrincipalName = principalName;
        final boolean proxyForPrincipal = !StringUtil.isEmpty(accessTokenRequest.getProxyForPrincipal());
        if (proxyForPrincipal) {

            // we also need to verify that we are not returning id tokens.
            // proxy principal functionality is only valid for access tokens

            if (tokenScope.isOpenIdScope()) {
                throw requestError("Proxy Principal cannot request id tokens", caller,
                        domainName, principalDomain);
            }

            proxyUser = principalName;
            principalName = accessTokenRequest.getProxyForPrincipal();
        }

        Map<String, Set<String>> rolesByDomain = new HashMap<>();
        int tokenTimeout = Integer.MAX_VALUE;
        boolean scopeAdjusted = false;
        for (String scopeDomainName : scopeDomainNames) {

            validate(scopeDomainName, TYPE_DOMAIN_NAME, principalDomain, caller);

            String[] requestedRoles = tokenScope.getRoleNames(scopeDomainName);
            if (requestedRoles != null) {
                for (String requestedRole : requestedRoles) {
                    validate(requestedRole, TYPE_ENTITY_NAME, principalDomain, caller);
                }
            }

            // first retrieve our domain data object from the cache

            DataCache data = dataStore.getDataCache(scopeDomainName);
            if (data == null) {
                setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
                throw notFoundError("No such domain: " + scopeDomainName, caller,
                        ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
            }

            validateAuthorizationDetails(accessTokenRequest.getAuthzDetails(), requestedRoles, data, caller,
                    scopeDomainName, principalDomain);

            // check if the authorized service domain matches to the
            // requested domain name

            checkRoleTokenAuthorizedServiceRequest(principal, scopeDomainName, caller);

            // process our request and retrieve the roles for the principal

            Set<String> roles = new HashSet<>();
            dataStore.getAccessibleRoles(data, scopeDomainName, requestPrincipalName, requestedRoles, false, roles, false);

            // we return failure if we don't have access to any roles

            if (roles.isEmpty()) {
                throw forbiddenError(tokenErrorMessage(caller, requestPrincipalName, scopeDomainName, requestedRoles),
                        caller, scopeDomainName, principalDomain);
            }

            // log if the principal was authorized for any roles that were not
            // part of the requested role list

            logUnrequestedRoles(requestPrincipalName, requestedRoles, roles);

            // if this is proxy for operation then we want to make sure that
            // both principals have access to the same set of roles so we'll
            // remove any roles that are authorized by only one of the principals

            if (proxyForPrincipal) {
                Set<String> rolesForProxy = new HashSet<>();
                dataStore.getAccessibleRoles(data, scopeDomainName, accessTokenRequest.getProxyForPrincipal(), requestedRoles,
                        false, rolesForProxy, false);
                roles.retainAll(rolesForProxy);

                // check again in case we removed all the roles and ended up
                // with an empty set

                if (roles.isEmpty()) {
                    throw forbiddenError(tokenErrorMessage(caller, accessTokenRequest.getProxyForPrincipal(), scopeDomainName,
                            requestedRoles), caller, scopeDomainName, principalDomain);
                }
            }

            // if the request was done by a role certificate we need to make sure
            // that it is issued for the roles we're returning in the role token

            if (!isPrincipalRoleCertificateAccessValid(principal, scopeDomainName, roles)) {
                throw forbiddenError("Role based Principal does not include all roles",
                        caller, scopeDomainName, principalDomain);
            }

            rolesByDomain.put(scopeDomainName, roles);
            int domainTokenTimeout = determineTokenTimeout(data, roles, null, accessTokenRequest.getExpiryTime());
            tokenTimeout = Math.min(tokenTimeout, domainTokenTimeout);
            if (tokenScope.sendScopeResponse() || requestedRoles != null && requestedRoles.length != roles.size()) {
                scopeAdjusted = true;
            }
        }

        long iat = System.currentTimeMillis() / 1000;
        List<String> tokenScopes = generateAccessTokenScopeList(rolesByDomain, domainName);

        AccessToken accessToken = new AccessToken();
        accessToken.setVersion(1);
        accessToken.setJwtId(UUID.randomUUID().toString());
        accessToken.setAudience(getAccessTokenAudience(domainName, accessTokenRequest.isRoleInAudClaim(), tokenScopes));
        accessToken.setClientId(principalName);
        accessToken.setIssueTime(iat);
        accessToken.setAuthTime(iat);
        accessToken.setExpiryTime(iat + tokenTimeout);
        accessToken.setUserId(principalName);
        accessToken.setSubject(principalName);
        accessToken.setIssuer(issuerResolver.getAccessTokenIssuer(ctx.request(), accessTokenRequest.isUseOpenIDIssuer()));
        accessToken.setProxyPrincipal(proxyUser);
        accessToken.setScope(tokenScopes);
        accessToken.setAuthorizationDetails(accessTokenRequest.getAuthzDetails());
        accessToken.setPrincipalIssuer(principal.getIssuerIdentity());

        if (actor != null) {
            accessToken.setMayActEntry(AccessToken.CLAIM_SUBJECT, actor);
        }

        setAccessTokenConfirmation(accessToken, principal, accessTokenRequest);

        ServerPrivateKey privateKey = getSignPrivateKey(accessTokenRequest.getKeyType());
        String accessJwts = accessToken.getSignedToken(privateKey.getKey(), privateKey.getId(), privateKey.getAlgorithm());

        // now let's check to see if we need to create openid token

        String idJwts = null;
        if (tokenScope.isOpenIdScope()) {

            final String serviceName = tokenScope.getServiceName();
            validate(serviceName, TYPE_SIMPLE_NAME, principalDomain, caller);

            IdToken idToken = new IdToken();
            idToken.setVersion(1);
            idToken.setAudience(tokenScope.getDomainName() + "." + serviceName);
            idToken.setSubject(principalName);
            idToken.setIssuer(issuerResolver.getAccessTokenIssuer(ctx.request(), accessTokenRequest.isUseOpenIDIssuer()));
            idToken.setPrincipalIssuer(principal.getIssuerIdentity());

            // id tokens are only valid for up to 12 hours max
            // (value configured as a system property).
            // we'll use the user specified timeout unless it's
            // over the configured max

            idToken.setIssueTime(iat);
            idToken.setAuthTime(iat);
            idToken.setExpiryTime(iat + determineAccessIdTokenTimeout(tokenTimeout));

            idJwts = idToken.getSignedToken(privateKey.getKey(), privateKey.getId(), privateKey.getAlgorithm());
        }

        AccessTokenResponse response = new AccessTokenResponse().setAccess_token(accessJwts)
                .setToken_type(accessTokenType(accessTokenRequest)).setExpires_in(tokenTimeout).setId_token(idJwts);

        // if either we were asked for full domain roles or the requested list of roles
        // does not match the returned list of roles then we need to return the updated
        // set of scopes

        if (scopeAdjusted || scopeDomainNames.size() > 1) {
            if (scopeDomainNames.size() == 1) {
                final String scopeDomainName = scopeDomainNames.iterator().next();
                response.setScope(generateScopeResponse(rolesByDomain.get(scopeDomainName),
                        scopeDomainName, tokenScope.isOpenIdScope()));
            } else {
                response.setScope(generateScopeResponse(tokenScopes, tokenScope.isOpenIdScope()));
            }
        }

        return response;
    }

    private void validateAuthorizationDetails(final String authzDetails, final String[] requestedRoles,
            DataCache data, final String caller, final String domainName, final String principalDomain) {

        // if we have no authz details specified then there is nothing to check

        if (StringUtil.isEmpty(authzDetails)) {
            return;
        }

        // authz details must not exceed our configured limit

        if (authzDetails.length() > maxAuthzDetailsLength) {
            throw requestError("Authorization Details exceeds configured length limit",
                    caller, domainName, principalDomain);
        }

        // if we have a single role defined in our request, extract the authz details
        // defined for the role

        List<AuthzDetailsEntity> roleAuthzDetails = null;
        if (requestedRoles != null && requestedRoles.length == 1) {
            roleAuthzDetails = data.getAuthzDetailsEntities(requestedRoles[0]);
        }

        // at this point we must either have a single role defined or
        // some system authz details

        if (systemAuthzDetails == null && roleAuthzDetails == null) {
            throw requestError("Authorization Details not valid for this request",
                    caller, domainName, principalDomain);
        }

        // let's parse our authz details into a struct first

        List<LinkedHashMap> authzDetailsList = JSON.fromString(authzDetails, List.class);
        if (authzDetailsList == null) {
            LOGGER.error("Unable to parse authz details: {}", authzDetails);
            throw requestError("Invalid Authorization Details data", caller, domainName, principalDomain);
        }

        // we should iterate through the given authz object and make sure those
        // are valid for the given role and/or system

        for (LinkedHashMap authzDetailsItem : authzDetailsList) {

            // first check to see if this is valid based on role config

            if (roleAuthzDetails != null && validateAuthzDetailsAgainstConfig(authzDetailsItem, roleAuthzDetails)) {
                continue;
            }

            // next check if this is valid based on server config

            if (systemAuthzDetails != null && validateAuthzDetailsAgainstConfig(authzDetailsItem, systemAuthzDetails.getEntities())) {
                continue;
            }

            throw requestError("Authorization Details configuration mismatch", caller, domainName, principalDomain);
        }
    }

    boolean validateAuthzDetailsAgainstConfig(LinkedHashMap authzDetailsItem, List<AuthzDetailsEntity> authzDetails) {

        // first let's look for the config with the same type

        final String type = (String) authzDetailsItem.get(KEY_TYPE);
        for (AuthzDetailsEntity entity : authzDetails) {

            if (!entity.getType().equals(type)) {
                continue;
            }

            // go through other top level fields and make sure those
            // are defined as fields in the config

            Set<String> fields = authzDetailsItem.keySet();
            for (String fieldName : fields) {
                // skip the type field
                if (KEY_TYPE.equals(fieldName)) {
                    continue;
                }
                if (!entity.isValidField(fieldName)) {
                    LOGGER.error("Invalid field name {} in request", fieldName);
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    boolean compareRoleSets(Set<String> set1, Set<String> set2) {

        if (set1.size() != set2.size()) {
            LOGGER.error("Role sets do not have the same size: {} vs. {}", set1.size(), set2.size());
            return false;
        }

        for (String item : set1) {
            if (!set2.contains(item)) {
                return false;
            }
        }

        return true;
    }

    public RoleAccess getRoleAccess(ResourceContext ctx, String domainName, String principal) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(principal, TYPE_PRINCIPAL_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);
        principal = normalizeDomainAliasUser(principal.toLowerCase());

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("getRoleAccess(domain: {}, principal: {})", domainName, principal);
        }

        // first retrieve our domain data object from the cache

        DataCache data = dataStore.getDataCache(domainName);
        if (data == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("getRoleAccess: No such domain: " + domainName,
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // process our request and retrieve the roles for the principal

        Set<String> roles = new HashSet<>();
        dataStore.getAccessibleRoles(data, domainName, principal, null, false, roles, false);

        return new RoleAccess().setRoles(new ArrayList<>(roles));
    }

    @Override
    public RoleToken postRoleCertificateRequest(ResourceContext ctx, String domainName,
            String roleName, RoleCertificateRequest req) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(roleName, TYPE_ENTITY_NAME, principalDomain, caller);
        validate(req, TYPE_ROLE_CERTIFICATE_REQUEST, principalDomain, caller);

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        final String ipAddress = ServletRequestUtil.getRemoteAddress(ctx.request());

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);
        roleName = roleName.toLowerCase();

        // parse our request object

        X509RoleCertRequest certReq;
        try {
            certReq = new X509RoleCertRequest(req.getCsr(), spiffeUriManager, certificateDataValidator);
        } catch (CryptoException ex) {
            throw requestError("Unable to parse PKCS10 CSR: " + ex.getMessage(),
                    caller, domainName, principalDomain);
        }

        // make sure the request csr matches our role domain and name

        final String fullRoleName = ResourceUtils.roleResourceName(domainName, roleName);
        if (!certReq.getCommonName().equals(fullRoleName)) {
            throw requestError("Role Certificate Request mismatch: " + certReq.getCommonName() +
                    "/" + fullRoleName, caller, principalDomain, principalDomain);
        }

        // process the request

        final String x509Cert = processRoleCertificateRequest(ctx, principal, principalDomain,
                certReq, ipAddress, req);

        final X509Certificate roleCert = Crypto.loadX509Certificate(x509Cert);
        RoleToken roleToken = new RoleToken().setToken(x509Cert)
                .setExpiryTime(roleCert.getNotAfter().getTime() / 1000);

        // log our certificate

        instanceCertManager.logX509Cert(principal, ipAddress, ZTSConsts.ZTS_SERVICE, null, roleCert);
        return roleToken;
    }

    String processRoleCertificateRequest(ResourceContext ctx,  final Principal principal,
             final String principalDomain, X509RoleCertRequest certReq, final String ipAddress,
             RoleCertificateRequest req) {

        final String caller = ctx.getApiName();
        final String domainName = certReq.getReqRoleDomain();
        final String roleName = certReq.getReqRoleName();

        // validate principal object to make sure we're not
        // processing a role identity and instead we require
        // a service identity

        validatePrincipalNotRoleIdentity(principal, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        String proxyForPrincipal = req.getProxyForPrincipal();

        if (proxyForPrincipal != null) {
            proxyForPrincipal = normalizeDomainAliasUser(proxyForPrincipal.toLowerCase());
        }

        // verify that this is not an authorized service principal
        // which is only supported for get role token operations

        if (isAuthorizedServicePrincipal(principal)) {
            throw forbiddenError("Authorized Service Principals not allowed", caller, domainName, principalDomain);
        }

        // get our principal's name

        String principalName = principal.getFullName();

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("processRoleCertificateRequest(domain: {}, principal: {}, role: {}, proxy-for: {})",
                    domainName, principalName, roleName, proxyForPrincipal);
        }

        // we can only have a proxy for principal request if the original
        // caller is authorized for such operations

        if (proxyForPrincipal != null && !isAuthorizedProxyUser(authorizedProxyUsers, principalName)) {
            throw forbiddenError("Principal: " + principalName + " not authorized for proxy role certificate request",
                    caller, domainName, principalDomain);
        }

        // first retrieve our domain data object from the cache

        DataCache data = dataStore.getDataCache(domainName);
        if (data == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("No such domain: " + domainName, caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // process our request and retrieve the roles for the principal

        String[] requestedRoleList = { roleName };
        Set<String> roles = new HashSet<>();
        dataStore.getAccessibleRoles(data, domainName, principalName, requestedRoleList, true, roles, false);

        // the accessible role lookup carries out a suffix match against the
        // requested role name, so we must verify that the role we're asked to
        // issue a certificate for is a role the principal is actually a member of

        if (!roles.contains(roleName)) {
            throw forbiddenError(tokenErrorMessage(caller, principalName, domainName, requestedRoleList),
                    caller, domainName, principalDomain);
        }

        // if this is proxy for operation then we want to make sure that
        // both principals have access to the same set of roles so we'll
        // remove any roles that are authorized by only one of the principals

        String proxyUser = null;
        if (proxyForPrincipal != null) {

            Set<String> rolesForProxy = new HashSet<>();
            dataStore.getAccessibleRoles(data, domainName, proxyForPrincipal, requestedRoleList, true, rolesForProxy, false);
            roles.retainAll(rolesForProxy);

            // check again in case the proxy principal is not a member of the
            // requested role and we ended up removing it from our set

            if (!roles.contains(roleName)) {
                throw forbiddenError(tokenErrorMessage(caller, proxyForPrincipal, domainName, requestedRoleList),
                        caller, domainName, principalDomain);
            }

            // we need to switch our principal

            proxyUser = principalName;
            principalName = proxyForPrincipal;
        }

        // validate request/csr details

        X509Certificate cert = principal.getX509Certificate();

        if (!validateRoleCertificateRequest(certReq, principalName, proxyUser, cert, ipAddress)) {
            throw requestError("Unable to validate cert request", caller, domainName, principalDomain);
        }

        // If no previous cert before / after specified, process in high priority.
        // Otherwise, priority depends on the duration of the previous certificate.

        Priority priority = Priority.High;
        if (req.getPrevCertNotAfter() != null && req.getPrevCertNotBefore() != null) {
            priority = ZTSUtils.getCertRequestPriority(req.getPrevCertNotBefore().toDate(), req.getPrevCertNotAfter().toDate());
        }

        int expiryTime = determineRoleCertTimeout(data, roles, (int) req.getExpiryTime());
        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("Role Certificate Priority: {}, expiryTime: {}", priority, expiryTime);
        }

        final String x509Cert = instanceCertManager.generateX509Certificate(null, null, req.getCsr(),
                InstanceProvider.ZTS_CERT_USAGE_CLIENT, expiryTime, priority,
                getPrincipalDomainSignerKeyId(data.getDomainData(), principalDomain, principal.getName(),
                        validateCertSignerKeyId(req.getX509CertSignerKeyId()), true));
        if (StringUtil.isEmpty(x509Cert)) {
            throw serverError("Unable to create certificate from the cert signer", caller, domainName, principalDomain);
        }

        return x509Cert;
    }

    String getRequestDomainKeyId(final DomainData domainData, boolean x509) {

        // if the request domain data is provided, then we need to check if
        // the domain administrator has decided to ignore the service signer
        // key id and use the domain signer key id instead. this will be set
        // for role certificate requests only. the check is based on the
        // configured domain tag value

        if (domainData == null || domainData.tags == null) {
            return null;
        }

        TagValueList tagValues = domainData.tags.get(ZTSConsts.ZTS_ROLE_CERT_USE_DOMAIN_SIGNER_KEY_ID_TAG);
        if (tagValues == null || tagValues.getList() == null) {
            return null;
        }

        if (tagValues.getList().contains(ZTSConsts.ZTS_VALUE_TRUE)) {
            return x509 ? getServiceX509KeySignerId(domainData, null, null) : getServiceSshKeySignerId(domainData, null, null);
        } else {
            return null;
        }
    }

    String getPrincipalDomainSignerKeyId(final DomainData requestDomainData, final String principalDomain,
            final String serviceName, final String requestKeyId, boolean x509) {

        // if the request domain data is provided, then we need to check if
        // the domain administrator has decided to ignore the service signer
        // key id and use the domain signer key id instead. this will be set
        // for role certificate requests only

        String keyId = getRequestDomainKeyId(requestDomainData, x509);
        if (!StringUtil.isEmpty(keyId)) {
            return keyId;
        }

        DomainData domainData = dataStore.getDomainData(principalDomain);
        if (domainData == null) {
            return requestKeyId;
        }

        // look up the service identity in the domain

        final String fullServiceName = ResourceUtils.serviceResourceName(principalDomain, serviceName);
        com.yahoo.athenz.zms.ServiceIdentity serviceIdentity = lookupZMSServiceIdentity(domainData, fullServiceName);
        keyId = x509 ? getServiceX509KeySignerId(domainData, serviceIdentity, requestKeyId)
                : getServiceSshKeySignerId(domainData, serviceIdentity, requestKeyId);
        return StringUtil.isEmpty(keyId) ? requestKeyId : keyId;
    }

    int getConfiguredRoleListExpiryTimeMins(Map<String, String[]> requestedRoleList) {

        int maxAllowedExpiry = 0;
        for (String domainName : requestedRoleList.keySet()) {

            DataCache data = dataStore.getDataCache(domainName);
            if (data == null) {
                continue;
            }

            Set<String> roles = new HashSet<>();
            Collections.addAll(roles, requestedRoleList.get(domainName));
            int domainMaxAllowedExpiry = getConfiguredRoleCertExpiryTimeMins(data, roles);

            // now update our total expiry time only if the value we determined
            // for the given domain is smaller

            if (domainMaxAllowedExpiry > 0 && (maxAllowedExpiry == 0 || domainMaxAllowedExpiry < maxAllowedExpiry)) {
                maxAllowedExpiry = domainMaxAllowedExpiry;
            }
        }

        return maxAllowedExpiry;
    }

    int getConfiguredRoleCertExpiryTimeMins(DataCache data, Set<String> roles) {

        // first we're going to determine the min allowed expiry
        // time for the given set of roles

        int maxAllowedExpiry = 0;
        for (String role: roles) {
            RoleMeta rm = data.getRoleMeta(role);
            if (rm == null) {
                continue;
            }
            Integer certExpiryMins = rm.getCertExpiryMins();
            if (certExpiryMins == null) {
                continue;
            }
            if (certExpiryMins > 0 && (maxAllowedExpiry == 0 || certExpiryMins < maxAllowedExpiry)) {
                maxAllowedExpiry = certExpiryMins;
            }
        }

        // if we don't have a value specified then we're going
        // to look at the domain value if one is configured

        if (maxAllowedExpiry == 0) {
            Integer certExpiryMins = data.getDomainData().getRoleCertExpiryMins();
            if (certExpiryMins != null && certExpiryMins > 0) {
                maxAllowedExpiry = certExpiryMins;
            }
        }

        return maxAllowedExpiry;
    }

    int determineRoleCertTimeout(DataCache data, Set<String> roles, int reqTime) {

        // fetch the configured max allowed value for all roles in the set

        int maxAllowedExpiry = getConfiguredRoleCertExpiryTimeMins(data, roles);

        // finally we're going to check if the caller has requested
        // some thing smaller only if we have a limit configured

        if (reqTime > 0 && (maxAllowedExpiry == 0 || reqTime < maxAllowedExpiry)) {
            maxAllowedExpiry = reqTime;
        }

        return maxAllowedExpiry;
    }

    int determineRoleCertTimeout(Map<String, String[]> requestedRoleList, int reqTime) {

        // fetch the configured max allowed value for all roles in the set

        int maxAllowedExpiry = getConfiguredRoleListExpiryTimeMins(requestedRoleList);

        // finally we're going to check if the caller has requested
        // some thing smaller only if we have a limit configured

        if (reqTime > 0 && (maxAllowedExpiry == 0 || reqTime < maxAllowedExpiry)) {
            maxAllowedExpiry = reqTime;
        }

        return maxAllowedExpiry;
    }

    boolean validateRoleCertificateRequest(X509RoleCertRequest certReq, final String principal,
            final String proxyUser, X509Certificate cert, final String ip) {

        if (!certReq.validate(principal, proxyUser, cert, validCertSubjectOrgValues,
                validateRoleCertDnsNames, validateCertUriSchemes)) {
            return false;
        }

        // validate the role cert has the correct subject ou

        if (!validateRoleCertSubjectOU(certReq, cert)) {
            return false;
        }

        // validate uriHostname in request matches the uriHostname in cert

        if (!validateUriHostname(certReq.getUriHostname(), cert)) {
            LOGGER.error("unable to validate uri hostname: {}", certReq.getUriHostname());
            return false;
        }

        // validate InstanceID in request matches the instanceid in the cert

        if (!validateInstanceId(certReq.getInstanceId(), cert)) {
            LOGGER.error("unable to match request id: {} with cert id: {}",
                    certReq.getInstanceId(), X509CertUtils.extractRequestInstanceId(cert));
            return false;
        }

        // validate the ip address if any provided

        return !verifyCertRequestIP || certReq.validateIPAddress(cert, ip);
    }

    boolean validateRoleCertSubjectOU(X509RoleCertRequest certReq, X509Certificate cert) {

        if (!verifyCertSubjectOU) {
            return true;
        }

        // the role certificate can use the value from the service
        // certificate so let's fetch that information

        final String certOU = cert != null ? Crypto.extractX509CertSubjectOUField(cert) : null;

        // validate the CSR subject ou field

        return certReq.validateSubjectOUField(null, certOU, validCertSubjectOrgUnitValues);
    }

    /**
     * validateUriHostname verifies that a non-empty uriHostname (typically found in SanURI of the CSR) matches
     * the hostname present in SanURI of the certificate of the request
     * @param uriHostname hostname present in SanURI of the request CSR
     * @param cert incoming request certificate
     * @return true or false
     */
    boolean validateUriHostname(String uriHostname, X509Certificate cert) {
        // if there is no hostname in SanURI, there is nothing to do
        if (uriHostname == null || uriHostname.isEmpty()) {
            return true;
        }

        return uriHostname.equals(X509CertUtils.extractItemFromURI(Crypto.extractX509CertURIs(cert), ZTSConsts.ZTS_CERT_HOSTNAME_URI));
    }

    /**
     * validateInstanceId verifies that when non-empty instanceId (found in SanURI of the CSR) matches the instanceId
     * present in the certificate of the request
     * @param instanceId id present in the CSR
     * @param cert incoming request certificate
     * @return true or false
     */
    boolean validateInstanceId(String instanceId, X509Certificate cert) {
        if (instanceId == null || instanceId.isEmpty()) {
            return true;
        }

        return instanceId.equals(X509CertUtils.extractRequestInstanceId(cert));
    }

    @Override
    public RoleCertificate postRoleCertificateRequestExt(ResourceContext ctx, RoleCertificateRequest req) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        validateRequest(ctx.request(), principalDomain, caller);
        validate(req, TYPE_ROLE_CERTIFICATE_REQUEST, principalDomain, caller);

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        final String ipAddress = ServletRequestUtil.getRemoteAddress(ctx.request());

        X509RoleCertRequest certReq;
        try {
            certReq = new X509RoleCertRequest(req.getCsr(), spiffeUriManager, certificateDataValidator);
        } catch (CryptoException ex) {
            throw requestError("Unable to parse PKCS10 CSR: " + ex.getMessage(),
                    caller, principalDomain, principalDomain);
        }

        // validate the domain and role name in the request before adding
        // them to the access log and processing the request

        validate(certReq.getReqRoleDomain(), TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(certReq.getReqRoleName(), TYPE_ENTITY_NAME, principalDomain, caller);

        // include cert request details in the query access log to help
        // with debugging requests

        ctx.request().setAttribute(ACCESS_LOG_ADDL_QUERY, "roleName=" +
                        ResourceUtils.roleResourceName(certReq.getReqRoleDomain(), certReq.getReqRoleName()));

        // process the request

        final String x509Cert = processRoleCertificateRequest(ctx, principal, principalDomain,
                certReq, ipAddress, req);

        RoleCertificate roleCertificate = new RoleCertificate().setX509Certificate(x509Cert);

        // log our certificate

        instanceCertManager.logX509Cert(principal, ipAddress, ZTSConsts.ZTS_SERVICE,
                null, Crypto.loadX509Certificate(x509Cert));

        return roleCertificate;
    }

    @Override
    public RoleAccess getRolesRequireRoleCert(ResourceContext ctx, String principal) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);

        // If principal not specified, get roles for current user

        if (StringUtil.isEmpty(principal)) {
            principal = ((RsrcCtxWrapper) ctx).principal().getFullName();
        }
        validate(principal, TYPE_PRINCIPAL_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZTS Server
        // saves all of its object names in lower case

        principal = principal.toLowerCase();

        RoleAccess roleList = new RoleAccess();
        roleList.setRoles(dataStore.getRolesRequireRoleCert(principal));
        return roleList;
    }

    @Override
    public Workloads getWorkloadsByService(ResourceContext ctx, String domainName, String serviceName) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(serviceName, TYPE_ENTITY_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        domainName = domainName.toLowerCase();
        serviceName = serviceName.toLowerCase();
        setRequestDomain(ctx, domainName);

        return getWorkloadsByServiceFromStore(domainName, serviceName, caller, principalDomain);
    }

    Workloads getWorkloadsByServiceFromStore(String domainName, String serviceName, String caller, String principalDomain) {
        DomainData domainData = dataStore.getDomainData(domainName);
        if (domainData == null) {
            throw requestError("Domain data not found. Invalid domain.",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        Workloads workloads = new Workloads();
        workloads.setWorkloadList(new ArrayList<>());
        final String fullServicePrincipal = AthenzUtils.getPrincipalName(domainName, serviceName);
        final Timestamp currTimestamp = Timestamp.fromCurrentTime();

        // get static list defined in ZMS from data store
        List<String> ipAddresses = domainData.getServices().stream()
                .filter(si -> fullServicePrincipal.equals(si.getName()) && si.getHosts() != null)
                .flatMap(si -> si.getHosts().stream())
                .collect(Collectors.toList());
        List<Workload> workloadList = ipAddresses.stream()
                .map(s -> new Workload().setProvider("Static").setUpdateTime(currTimestamp)
                        .setUuid(s)
                        .setIpAddresses(Collections.singletonList(s)))
                .collect(Collectors.toList());
       if (!workloadList.isEmpty()) {
           workloads.getWorkloadList().addAll(workloadList);
       }

        //get dynamic list from workloads store
        List<Workload> dynamicWorkloadList = instanceCertManager.getWorkloadsByService(domainName, serviceName);
       if (!dynamicWorkloadList.isEmpty()) {
           workloads.getWorkloadList().addAll(dynamicWorkloadList);
       }
        return workloads;
    }

    @Override
    public Workloads getWorkloadsByIP(ResourceContext ctx, String ip) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);
        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }
        validateRequest(ctx.request(), principalDomain, caller);
        validateIpAddress(ip, "getWorkloadsByIP", null, principalDomain);

        //get dynamic list from workloads store
        return new Workloads().setWorkloadList(instanceCertManager.getWorkloadsByIp(ip));
    }

    @Override
    public TransportRules getTransportRules(ResourceContext ctx, String domainName, String serviceName) {
        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(serviceName, TYPE_ENTITY_NAME, principalDomain, caller);

        TransportRules transportRules = new TransportRules();
        transportRules.setIngressRules(new ArrayList<>());
        transportRules.setEgressRules(new ArrayList<>());

        Map<String, List<String>> transportRulesBaseData = dataStore.getDataCache(domainName).getTransportRulesInfoForService(serviceName);
        Workloads workloads;
        if (transportRulesBaseData != null) {
            for (Map.Entry<String, List<String>> entry : transportRulesBaseData.entrySet()) {
                final TransportRule transportBaseRule = TransportRulesProcessor.parseTransportRuleAction(entry.getKey());
                for (String member : entry.getValue()) {
                    if (transportBaseRule != null) {
                        workloads = getWorkloadsByServiceFromStore(AthenzUtils.extractPrincipalDomainName(member),
                                AthenzUtils.extractPrincipalServiceName(member), caller, principalDomain);
                        for (Workload wl : workloads.getWorkloadList()) {
                            if (transportBaseRule.getDirection() == TransportDirection.IN) {
                                transportRules.getIngressRules().addAll(wl.getIpAddresses().stream().map(
                                        ip ->  getTransportRule(transportBaseRule, ip)).collect(Collectors.toList()));
                            } else {
                                transportRules.getEgressRules().addAll(wl.getIpAddresses().stream().map(
                                        ip -> getTransportRule(transportBaseRule, ip)).collect(Collectors.toList()));
                            }
                        }
                    }
                }
            }
        }
        return transportRules;
    }

    TransportRule getTransportRule(final TransportRule transportBaseRule, String ip) {
        TransportRule transportRule = new TransportRule();
        transportRule.setEndPoint(ip);
        transportRule.setPort(transportBaseRule.getPort());
        transportRule.setSourcePortRange(transportBaseRule.getSourcePortRange());
        transportRule.setProtocol(transportBaseRule.getProtocol());
        transportRule.setDirection(transportBaseRule.getDirection());
        return transportRule;
    }

    boolean isAuthorizedServicePrincipal(final Principal principal) {
        final String authorizedService = principal.getAuthorizedService();
        return (authorizedService != null && !authorizedService.isEmpty());
    }

    public AWSTemporaryCredentials getAWSTemporaryCredentials(ResourceContext ctx, String domainName,
            String roleName, Integer durationSeconds, String externalId) {

        final String caller = ctx.getApiName();

        // we need to make sure we don't log the external id in
        // our access log files so we're going to set the attribute
        // to skip the query parameters

        ctx.request().setAttribute(ServerCommonConsts.REQUEST_URI_SKIP_QUERY, Boolean.TRUE);

        final String principalDomain = logPrincipalAndGetDomain(ctx);
        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);

        // verify that this is not an authorized service principal
        // which is only supported for get role token operations

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();

        if (isAuthorizedServicePrincipal(principal)) {
            throw forbiddenError("Authorized Service Principals not allowed",
                    caller, domainName, principalDomain);
        }

        // validate principal object to make sure we're not
        // processing a role identity and instead we require
        // a service identity

        validatePrincipalNotRoleIdentity(principal, caller);

        // since the role name might contain a path and thus it has
        // been encoded, we're going to decode it first before using it

        try {
            roleName = URLDecoder.decode(roleName, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            LOGGER.error("Unable to decode {} - error {}", roleName, ex.getMessage());
        }
        validate(roleName, TYPE_AWS_ARN_ROLE_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case. However, since
        // for roleName we need to pass that to AWS, we're not going to
        // convert here instead only for the authz check

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("getAWSTemporaryCredentials(domain: {}, role: {}, duration {}",
                    domainName, roleName, durationSeconds);
        }

        if (!cloudStore.isAwsEnabled()) {
            throw requestError("AWS support is not available", caller, domainName, principalDomain);
        }

        // get our principal's name

        final String principalName = principal.getFullName();
        final String roleResource = domainName + ":" + roleName.toLowerCase();

        // we need to first verify that our principal is indeed configured
        // with aws assume role assertion for the specified role and domain

        if (!verifyAWSAssumeRole(domainName, roleResource, principalName)) {
            throw forbiddenError("Athenz Configuration Error: Forbidden (assume_aws_role on "
                    + roleResource + " for " + principalName + ")", caller, domainName, principalDomain);
        }

        // now need to get the associated cloud account for the domain name

        Set<String> accounts = cloudStore.getAwsAccounts(domainName);
        if (accounts.isEmpty()) {
            throw requestError("Athenz Configuration Error: unable to retrieve AWS account for: "
                    + domainName, caller, domainName, principalDomain);
        }
        if (accounts.size() > 1) {
            throw requestError("more than one aws account found for domain: " + domainName,
                    caller, domainName, principalDomain);
        }
        final String account = accounts.iterator().next();

        // obtain the credentials from the cloud store

        StringBuilder errorMessage = new StringBuilder();
        AWSTemporaryCredentials creds = cloudStore.assumeAWSRole(account, roleName, principalName,
                durationSeconds, externalId, errorMessage);
        if (creds == null) {
            throw requestError("AWS Configuration Error: Unable to assume role " + roleName + " in domain " +
                            domainName + " for principal " + principalName + "error: " + errorMessage,
                            caller, domainName, principalDomain);
        }

        return creds;
    }

    boolean verifyAWSAssumeRole(String domainName, String roleResource, String principal) {

        // first retrieve our domain data object from the cache

        DataCache data = dataStore.getDataCache(domainName);
        if (data == null) {
            LOGGER.error("verifyAWSAssumeRole: unknown domain: {}", domainName);
            return false;
        }

        // retrieve the roles for the principal

        Set<String> roles = new HashSet<>();
        dataStore.getAccessibleRoles(data, domainName, principal, null, false, roles, true);

        if (roles.isEmpty()) {
            LOGGER.error("verifyAWSAssumeRole: Principal: {} has no access to any roles in domain: {}",
                    principal, domainName);
            return false;
        }

        // check to see if any of the roles give access to the specified resource

        Set<String> awsResourceSet;
        for (String role : roles) {
            awsResourceSet = data.getAWSResourceRoleSet(role);
            if (awsResourceSet != null && awsResourceSet.contains(roleResource)) {
                return true;
            }
        }

        LOGGER.error("verifyAWSAssumeRole: Principal: {} has no access to resource: {}" +
                " in domain: {}", principal, roleResource, domainName);

        return false;
    }

    X509CertRecord insertX509CertRecord(ResourceContext ctx, final String cn,
            final String provider, final String instanceId, final String serial,
            final Boolean certUsage, final Date expirationDate, final String hostName) {

        X509CertRecord x509CertRecord = new X509CertRecord();
        x509CertRecord.setService(cn);
        x509CertRecord.setProvider(provider);
        x509CertRecord.setInstanceId(instanceId);

        x509CertRecord.setCurrentSerial(serial);
        x509CertRecord.setCurrentIP(ServletRequestUtil.getRemoteAddress(ctx.request()));
        x509CertRecord.setCurrentTime(new Date());

        x509CertRecord.setPrevSerial(x509CertRecord.getCurrentSerial());
        x509CertRecord.setPrevIP(x509CertRecord.getCurrentIP());
        x509CertRecord.setPrevTime(x509CertRecord.getCurrentTime());
        x509CertRecord.setClientCert(certUsage);
        x509CertRecord.setExpiryTime(expirationDate);
        x509CertRecord.setHostName(hostName);
        x509CertRecord.setSvcDataUpdateTime(new Date());
        x509CertRecord.setSiaProvider(ServletRequestUtil.getSiaProvider(ctx.request()));

        // we must be able to update our database otherwise we will not be
        // able to validate the certificate during refresh operations

        if (!instanceCertManager.insertX509CertRecord(x509CertRecord)) {
            return null;
        }

        return x509CertRecord;
    }

    com.yahoo.athenz.zms.ServiceIdentity validateInstanceServiceIdentity(DomainData domainData,
            final String serviceName, final String caller) {

        // if the feature is not enforced there is nothing to do

        if (!validateInstanceServiceIdentity.get()) {
            return null;
        }

        // if the domain is one of the skip domains then we have no
        // need to check anything

        final String domainName = domainData.getName();
        for (String serviceSkipDomain : validateServiceSkipDomains) {
            // first, we perform validation using wildcards
            if (serviceSkipDomain.endsWith("*")) {
                String serviceSkipDomainPrefix = serviceSkipDomain.substring(0, serviceSkipDomain.length() - 1);
                if (domainName.startsWith(serviceSkipDomainPrefix)) {
                    return null;
                }
            } else if (serviceSkipDomain.equals(domainName)) {
                // if skipDomain doesn't have wildcard, we conduct a perfect match search
                return null;
            }
        }

        List<com.yahoo.athenz.zms.ServiceIdentity> services = domainData.getServices();
        if (services != null) {
            for (com.yahoo.athenz.zms.ServiceIdentity service : services) {
                if (service.getName().equalsIgnoreCase(serviceName)) {
                    return service;
                }
            }
        }

        LOGGER.error("validateInstanceServiceIdentity: {} not registered for caller {}", serviceName, caller);
        throw requestError("Service not registered in domain", caller, domainName, domainName);
    }

    @Override
    public InstanceRegisterToken getInstanceRegisterToken(ResourceContext ctx, String provider,
            String domain, String service, String instanceId) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(provider, TYPE_SERVICE_NAME, principalDomain, caller);
        validate(domain, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(service, TYPE_SIMPLE_NAME, principalDomain, caller);
        validate(instanceId, TYPE_PATH_ELEMENT, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case (e.g. domain, role,
        // policy, service, etc name)

        provider = provider.toLowerCase();
        domain = domain.toLowerCase();
        setRequestDomain(ctx, domain);
        service = service.toLowerCase();
        setRequestDomain(ctx, domain);

        // get our domain object and validate the service is correctly registered

        DomainData domainData = dataStore.getDomainData(domain);
        if (domainData == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("Domain not found: " + domain, caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        final String cn = ResourceUtils.serviceResourceName(domain, service);
        validateInstanceServiceIdentity(domainData, cn, caller);

        // run the authorization checks to make sure the provider has been
        // authorized to launch instances in Athenz and the service has
        // authorized this provider to launch its instances

        Principal providerService = createPrincipalForName(provider, principalDomain, caller);
        StringBuilder errorMsg = new StringBuilder(256);

        if (!instanceCertManager.authorizeLaunch(providerService, domain, service, errorMsg)) {
            throw forbiddenError(errorMsg.toString(), caller, domain, principalDomain);
        }

        // validate the provider is correct

        InstanceProvider instanceProvider = instanceProviderManager.getProvider(provider, hostnameResolver, privateKeyStore);
        if (instanceProvider == null) {
            throw requestError("unable to get instance for provider: " + provider,
                    caller, domain, principalDomain);
        }

        // generate our instance confirmation object

        Map<String, String> attributes = new HashMap<>();
        attributes.put(InstanceProvider.ZTS_INSTANCE_CLIENT_IP, ServletRequestUtil.getRemoteAddress(ctx.request()));

        // include the principal from the request object

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        attributes.put(InstanceProvider.ZTS_REQUEST_PRINCIPAL, principal.getFullName());
        attributes.put(InstanceProvider.ZTS_INSTANCE_ID, instanceId);

        InstanceConfirmation instance = new InstanceConfirmation()
                .setDomain(domain).setService(service).setProvider(provider)
                .setAttributes(attributes);

        // make sure to close our provider when its no longer needed

        InstanceRegisterToken instanceRegisterToken;
        try {
            instanceRegisterToken = instanceProvider.getInstanceRegisterToken(instance);
        } catch (Exception ex) {
            throw requestError("unable to get instance register token: " + ex.getMessage(),
                    caller, domain, principalDomain);
        } finally {
            closeInstanceProvider(instanceProvider);
        }

        return instanceRegisterToken;
    }

    void closeInstanceProvider(InstanceProvider instanceProvider) {

        // we only need to close our HTTP based providers since we need
        // to close the client object since we create a new http based
        // provider for every request. Class based providers are cached
        // re-used and thus do not need to be closed after every request.

        if (instanceProvider.getProviderScheme() == InstanceProvider.Scheme.HTTP) {
            instanceProvider.close();
        }
    }

    @Override
    public Response postInstanceRegisterInformation(ResourceContext ctx, InstanceRegisterInformation info) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        validateRequest(ctx.request(), principalDomain, caller);
        validate(info, TYPE_INSTANCE_REGISTER_INFO, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case (e.g. domain, role,
        // policy, service, etc name)

        AthenzObject.INSTANCE_REGISTER_INFO.convertToLowerCase(info);

        final String domain = info.getDomain().toLowerCase();
        setRequestDomain(ctx, domain);
        final String service = info.getService().toLowerCase();
        final String cn = ResourceUtils.serviceResourceName(domain, service);
        ((RsrcCtxWrapper) ctx).logPrincipal(cn);

        // before running any checks make sure it's coming from
        // an authorized ip address

        final String provider = info.getProvider();
        final String ipAddress = ServletRequestUtil.getRemoteAddress(ctx.request());
        if (!instanceCertManager.verifyInstanceCertIPAddress(provider, ipAddress)) {
            throw forbiddenError("Unknown IP: " + ipAddress + " for Provider: " + provider,
                    caller, domain, principalDomain);
        }

        // get our domain object and validate the service is correctly registered

        DomainData domainData = dataStore.getDomainData(domain);
        if (domainData == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("Domain not found: " + domain, caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        com.yahoo.athenz.zms.ServiceIdentity serviceIdentity = validateInstanceServiceIdentity(domainData, cn, caller);

        // run the authorization checks to make sure the provider has been
        // authorized to launch instances in Athenz and the service has
        // authorized this provider to launch its instances

        Principal providerService = createPrincipalForName(provider, principalDomain, caller);
        StringBuilder errorMsg = new StringBuilder(256);

        if (!instanceCertManager.authorizeLaunch(providerService, domain, service, errorMsg)) {
            throw forbiddenError(errorMsg.toString(), caller, domain, principalDomain);
        }

        // the jwt svid audience is caller specified, but it must not be in
        // the form of a role/group reference since the id token would be
        // indistinguishable from one generated by the server for a genuine
        // role member when role_in_aud_claim is requested

        validateTokenAudienceNotRoleOrGroup(info.getJwtSVIDAudience(), principalDomain, caller);

        if (StringUtil.isEmpty(info.getCsr())) {
            return postInstanceJWTRegister(ctx, info, domain, service, cn, principalDomain, domainData,
                provider, serviceIdentity, caller);
        } else {
            return postInstanceX509CertificateRegister(ctx, info, domain, service, cn, principalDomain,
                    domainData, provider, errorMsg, serviceIdentity, ipAddress, caller);
        }
    }

    Response postInstanceX509CertificateRegister(ResourceContext ctx, InstanceRegisterInformation info,
            final String domain, final String service, final String cn, final String principalDomain,
            DomainData domainData, final String provider, StringBuilder errorMsg,
            com.yahoo.athenz.zms.ServiceIdentity serviceIdentity, final String ipAddress, final String caller) {

        // make sure we have valid attestation data for our x.509 request

        if (StringUtil.isEmpty(info.getAttestationData())) {
            throw requestError("attestation data is required for x509 certificate request",
                    caller, domain, principalDomain);
        }

        // validate request/csr details

        X509ServiceCertRequest certReq;
        try {
            certReq = new X509ServiceCertRequest(info.getCsr(), spiffeUriManager, certificateDataValidator,
                    info.getX509CertInstanceId());
            certReq.setEmailValidator(certEmailValidator);
        } catch (CryptoException ex) {
            throw requestError("unable to parse PKCS10 CSR: " + ex.getMessage(),
                    caller, domain, principalDomain);
        }

        final String serviceDnsSuffix = domainData.getCertDnsDomain();
        final DataCache athenzSysDomainCache = dataStore.getDataCache(ServerCommonConsts.ATHENZ_SYS_DOMAIN);

        if (!certReq.validate(domain, service, provider, validCertSubjectOrgValues, athenzSysDomainCache,
                serviceDnsSuffix, info.getHostname(), info.getHostCnames(), hostnameResolver,
                info.getNamespace(), validateCertUriSchemes, errorMsg)) {
            throw requestError("CSR validation failed - " + errorMsg,
                    caller, domain, principalDomain);
        }

        // the instance id is extracted from the csr (san uri or dns name)
        // so we need to make sure it's a valid path element since it's
        // used as part of the key/path in the cert and ssh record stores

        final String certReqInstanceId = certReq.getInstanceId();
        validate(certReqInstanceId, TYPE_PATH_ELEMENT, principalDomain, caller);

        // get our instance provider, the method will throw an exception
        // if the provider is not found or invalid type

        InstanceProvider instanceProvider = getInstanceProvider(provider, InstanceProvider.SVIDType.X509,
                domain, principalDomain, caller);

        // include instance details in the query access log to help
        // with debugging requests

        ctx.request().setAttribute(ACCESS_LOG_ADDL_QUERY,
                getInstanceRegisterQueryLog(provider, certReqInstanceId, info.getHostname()));

        InstanceConfirmation instance = newInstanceConfirmationForRegister(ctx, provider, domain,
                service, info.getAttestationData(), certReqInstanceId, info.getHostname(),
                certReq, instanceProvider.getProviderScheme(), info.getCloud(),
                domainData.getFeatureFlags(),
                serviceIdentity != null ? serviceIdentity.getFeatureFlags() : null);

        // Store sanIP from CSR in a variable since instance attributes go through bunch of manipulations.
        // This is used to derive workload information from identity

        String sanIpStrForWorkloadStore = InstanceUtils.getInstanceProperty(instance.getAttributes(),
                InstanceProvider.ZTS_INSTANCE_SAN_IP);

        // make sure to close our provider when its no longer needed
        // and the method will do that for us

        instance = validateConfirmationData(ctx, instance, instanceProvider, domain, principalDomain,
             info.getHostname(), caller);

        // determine what type of certificate the provider is authorizing
        // this instance to get - possible values are: server, client or
        // null (indicating both client and server). Additionally, we're
        // going to see if the provider wants to impose an expiry time
        // though the certificate signer might decide to ignore that
        // request and override it with its own value. Other optional
        // attributes we get back from the provider include whether
        // the certs can be refreshed or ssh certs can be requested

        String certUsage = null;
        String certSubjectOU = null;
        String instancePrivateIp = null;
        int certExpiryTime = 0;
        boolean certRefresh = true;
        boolean sshCertAllowed = false;
        String attestedSshCertPrincipals = null;

        Map<String, String> instanceAttrs = instance.getAttributes();
        if (instanceAttrs != null) {
            certUsage = instanceAttrs.remove(InstanceProvider.ZTS_CERT_USAGE);
            certSubjectOU = instanceAttrs.remove(InstanceProvider.ZTS_CERT_SUBJECT_OU);
            instancePrivateIp = instanceAttrs.remove(InstanceProvider.ZTS_INSTANCE_PRIVATE_IP);
            certExpiryTime = ZTSUtils.parseInt(instanceAttrs.remove(InstanceProvider.ZTS_CERT_EXPIRY_TIME), 0);
            certRefresh = ZTSUtils.parseBoolean(instanceAttrs.remove(InstanceProvider.ZTS_CERT_REFRESH), true);
            sshCertAllowed = ZTSUtils.parseBoolean(instanceAttrs.remove(InstanceProvider.ZTS_CERT_SSH), false);
            attestedSshCertPrincipals = instanceAttrs.remove(InstanceProvider.ZTS_ATTESTED_SSH_CERT_PRINCIPALS);
        }
        Map<String, String> certSignerAttrs = InstanceUtils.extractCertSignerAttributes(instanceAttrs);

        // validate the CSR subject ou field. We're doing this check here
        // because the provider can tell us what the ou field should be

        if (verifyCertSubjectOU && !certReq.validateSubjectOUField(provider, certSubjectOU,
                validCertSubjectOrgUnitValues)) {
            throw requestError("CSR Subject OrgUnit validation failed", caller, domain, principalDomain);
        }

        // update the expiry time if one is provided in the request

        certExpiryTime = getServiceCertRequestExpiryTime(certExpiryTime, info.getExpiryTime(),
                domainData.getServiceCertExpiryMins());

        // generate certificate for the instance
        // Initial request from the workload gets highest priority

        Object timerX509CertMetric = metric.startTiming("certsignx509_timing", null, principalDomain);
        InstanceIdentity identity = instanceCertManager.generateIdentity(provider, null, info.getCsr(),
                cn, certUsage, certExpiryTime, Priority.High,
                getServiceX509KeySignerId(domainData, serviceIdentity, validateCertSignerKeyId(info.getX509CertSignerKeyId())),
                certSignerAttrs);
        metric.stopTiming(timerX509CertMetric, null, principalDomain);

        if (identity == null) {
            throw serverError("unable to generate identity", caller, domain, principalDomain);
        }

        // if we're asked then we should also generate an ssh
        // certificate for the instance as well

        if (sshCertAllowed) {
            Object timerSSHCertMetric = metric.startTiming("certsignssh_timing", null, principalDomain);

            // generate an ssh object for recording

            Set<String> attestedSshCertPrincipalSet = createSshPrincipalsSet(attestedSshCertPrincipals,
                    instancePrivateIp, ipAddress);
            SSHCertRecord certRecord = generateSSHCertRecord(ctx, cn, certReqInstanceId, instancePrivateIp);
            instanceCertManager.generateSSHIdentity(null, identity, info.getHostname(), info.getSsh(),
                    info.getSshCertRequest(), certRecord, ZTSConsts.ZTS_SSH_HOST, false, attestedSshCertPrincipalSet,
                    getServiceSshKeySignerId(domainData, serviceIdentity, info.getSshCertSignerKeyId()));
            metric.stopTiming(timerSSHCertMetric, null, principalDomain);
        }

        // set the other required attributes in the identity object

        identity.setAttributes(instanceAttrs);
        identity.setProvider(provider);
        identity.setInstanceId(certReqInstanceId);

        X509Certificate newCert = Crypto.loadX509Certificate(identity.getX509Certificate());
        final String certSerial = newCert.getSerialNumber().toString();

        // need to update our cert record with new certificate details
        // unless we're told by the provider that refresh is not allowed
        // thus no need to register the instance details

        if (certRefresh) {

            // we must be able to update our database otherwise we will not be
            // able to validate the certificate during refresh operations

            if (insertX509CertRecord(ctx, cn, provider, certReqInstanceId, certSerial,
                    InstanceProvider.ZTS_CERT_USAGE_CLIENT.equalsIgnoreCase(certUsage), newCert.getNotAfter(),
                    info.getHostname()) == null) {
                throw serverError("unable to update cert db", caller, domain, principalDomain);
            }
        }

        if (enableWorkloadStore && !athenzSysDomainCache.isWorkloadStoreExcludedProvider(provider)) {
            // insert into workloads store is on best-effort basis. No errors are thrown if the op is not successful.
            insertWorkloadRecord(cn, provider, certReqInstanceId, sanIpStrForWorkloadStore,
                    info.getHostname(), newCert.getNotAfter());
        }

        // if we're asked to return an identity token in addition to ZTS Certificate
        // then we'll generate one and include in the identity object

        if (info.getToken() == Boolean.TRUE) {
            identity.setServiceToken(getCertRequestServiceToken(ctx, info, domain, service, cn, ipAddress, newCert));
        }

        fillAthenzJWKConfig(ctx, info.getAthenzJWK(), info.getAthenzJWKModified(), identity);

        // log our certificate

        instanceCertManager.logX509Cert(null, ipAddress, provider, certReqInstanceId, newCert);

        final String location = "/zts/v1/instance/" + provider + "/" + domain
                + "/" + service + "/" + certReqInstanceId;
        return Response.status(ResourceException.CREATED).entity(identity)
                .header("Location", location).build();
    }

    String getCertRequestServiceToken(ResourceContext ctx,  InstanceRegisterInformation info, final String domain,
            final String service, final String cn, final String ipAddress, final X509Certificate newCert) {

        if (instanceRegisterTokenTypeJWT) {

            // we must have the audience value in order to generate a token
            // if the audience is not specified then we'll default as the issuer

            long iat = System.currentTimeMillis() / 1000;
            final String issuer = issuerResolver.getIDTokenIssuer(ctx.request(), null);

            IdToken idToken = new IdToken();
            idToken.setVersion(1);
            idToken.setAudience(StringUtil.isEmpty(info.getJwtSVIDAudience()) ? issuer : info.getJwtSVIDAudience());
            idToken.setIssuer(issuer);
            idToken.setNonce(StringUtil.isEmpty(info.getJwtSVIDNonce()) ? Crypto.randomSalt() : info.getJwtSVIDNonce());
            idToken.setIssueTime(iat);
            idToken.setAuthTime(iat);
            idToken.setSubject(cn);
            idToken.setPrincipalIssuer(principalIdentityIssuer.getIssuerIdentity(newCert));

            // for user principals we're going to use the default 1 hour while for
            // service principals 12 hours as the max timeout, unless the client
            // is explicitly asking for something smaller.

            long expiryTime = iat + determineOIDCIdTokenTimeout(domain, cn,
                    convertInstanceExpiryTimeToSeconds(info.getExpiryTime()));
            idToken.setExpiryTime(expiryTime);

            ServerPrivateKey signPrivateKey = getSignPrivateKey(info.getJwtSVIDKeyType());
            return idToken.getSignedToken(signPrivateKey.getKey(), signPrivateKey.getId(), signPrivateKey.getAlgorithm());

        } else {

            ServerPrivateKey privateKey = getServerPrivateKey(keyAlgoForProprietaryObjects);
            PrincipalToken svcToken = new PrincipalToken.Builder("S1", domain, service)
                    .expirationWindow(svcTokenTimeout).keyId(privateKey.getId()).host(serverHostName)
                    .ip(ipAddress).keyService(ZTSConsts.ZTS_SERVICE).build();
            svcToken.sign(privateKey.getKey());
            return svcToken.getSignedToken();
        }
    }

    Response postInstanceJWTRegister(ResourceContext ctx, InstanceRegisterInformation info,
            final String domain, final String service, final String cn, final String principalDomain,
            final DomainData domainData, final String provider, final com.yahoo.athenz.zms.ServiceIdentity serviceIdentity,
            final String caller) {

        // make sure we have valid audience value

        if (StringUtil.isEmpty(info.getJwtSVIDAudience())) {
            throw requestError("Audience is required for jwt SVID requests", caller, domain, principalDomain);
        }

        // we need to validate our spiffe value if one is provided

        final String spiffeUri = info.getJwtSVIDSpiffe();
        if (!StringUtil.isEmpty(spiffeUri)) {
            if (!spiffeUriManager.validateServiceCertUri(spiffeUri, domain, service, info.getNamespace())) {
                throw requestError("SPIFFE URI validation failed", caller, domain, principalDomain);
            }
        } else if (info.getJwtSVIDSpiffeSubject() == Boolean.TRUE) {
            throw requestError("SPIFFE URI is required when jwtSVIDSpiffeSubject is true",
                    caller, domain, principalDomain);
        }

        // get our instance provider, the method will throw an exception
        // if the provider is not found or invalid type

        InstanceProvider instanceProvider = getInstanceProvider(provider, InstanceProvider.SVIDType.JWT,
                domain, principalDomain, caller);

        // include instance details in the query access log to help
        // with debugging requests

        final String jwtReqInstanceId = info.getJwtSVIDInstanceId();

        ctx.request().setAttribute(ACCESS_LOG_ADDL_QUERY,
                getInstanceRegisterQueryLog(provider, jwtReqInstanceId, info.getHostname()));

        InstanceConfirmation instance = newInstanceConfirmationForRegister(ctx, provider, domain,
                service, info.getAttestationData(), jwtReqInstanceId, info.getHostname(),
                null, instanceProvider.getProviderScheme(), info.getCloud(),
                domainData.getFeatureFlags(),
                serviceIdentity != null ? serviceIdentity.getFeatureFlags() : null);

        // make sure to close our provider when its no longer needed
        // and the method will do that for us

        validateConfirmationData(ctx, instance, instanceProvider, domain, principalDomain,
             info.getHostname(), caller);

        // set the required attributes in the identity object

        InstanceIdentity identity = new InstanceIdentity();
        identity.setName(cn);
        identity.setProvider(provider);
        identity.setInstanceId(jwtReqInstanceId);

        // generate id token for the instance

        long iat = System.currentTimeMillis() / 1000;

        IdToken idToken = new IdToken();
        idToken.setVersion(1);
        idToken.setAudience(info.getJwtSVIDAudience());
        idToken.setIssuer(issuerResolver.getIDTokenIssuer(ctx.request(), null));
        idToken.setNonce(info.getJwtSVIDNonce());
        idToken.setIssueTime(iat);
        idToken.setAuthTime(iat);

        if (info.getJwtSVIDSpiffeSubject() == Boolean.TRUE) {
            idToken.setSubject(info.getJwtSVIDSpiffe());
        } else {
            idToken.setSubject(cn);
            if (!StringUtil.isEmpty(info.getJwtSVIDSpiffe())) {
                idToken.setSpiffe(info.getJwtSVIDSpiffe());
            }
        }

        String signerKeyId = getServiceX509KeySignerId(domainData, serviceIdentity, null);
        idToken.setPrincipalIssuer(principalIdentityIssuer.getIssuerIdentity(signerKeyId));

        // for user principals we're going to use the default 1 hour while for
        // service principals 12 hours as the max timeout, unless the client
        // is explicitly asking for something smaller.

        long expiryTime = iat + determineOIDCIdTokenTimeout(principalDomain, cn,
                convertInstanceExpiryTimeToSeconds(info.getExpiryTime()));
        idToken.setExpiryTime(expiryTime);

        ServerPrivateKey signPrivateKey = getSignPrivateKey(info.getJwtSVIDKeyType());
        identity.setServiceToken(idToken.getSignedToken(signPrivateKey.getKey(),
                signPrivateKey.getId(), signPrivateKey.getAlgorithm()));

        final String location = "/zts/v1/instance/" + provider + "/" + domain
                + "/" + service + "/" + jwtReqInstanceId;
        return Response.status(ResourceException.CREATED).entity(identity)
                .header("Location", location).build();
    }

    InstanceConfirmation validateConfirmationData(ResourceContext ctx, InstanceConfirmation instance,
                InstanceProvider instanceProvider, final String domain, final String principalDomain,
                final String hostname, final String caller) {

        // make sure to close our provider when its no longer needed
        // we keep our provider service name here since instance object
        // can be returned as null from the validation

        final String providerService = instance.getProvider();
        Object timerProviderMetric = metric.startTiming("providerregister_timing", providerService, null,
                null, null, Metric.TimerMetricType.PROVIDER_LATENCY);
        int providerStatusCode = ResourceException.OK;

        try {

            instance = instanceProvider.confirmInstance(instance);

        } catch (ProviderResourceException ex) {

            metric.increment("providerconfirm_failure", domain, providerService);
            providerStatusCode = (ex.getCode() == ProviderResourceException.GATEWAY_TIMEOUT) ?
                    ResourceException.GATEWAY_TIMEOUT : ResourceException.FORBIDDEN;
            throw error(providerStatusCode, getExceptionMsg("unable to verify attestation data: ", ctx,
                    ex, hostname), caller, domain, principalDomain);

        } catch (Exception ex) {

            metric.increment("providerconfirm_failure", domain, providerService);
            providerStatusCode = ResourceException.FORBIDDEN;
            throw forbiddenError(getExceptionMsg("unable to verify attestation data: ", ctx, ex, hostname),
                    caller, domain, principalDomain);

        } finally {

            metric.stopTiming(timerProviderMetric, providerService, null, null, providerStatusCode, null);
            closeInstanceProvider(instanceProvider);
        }

        metric.increment("providerconfirm_success", domain, providerService);
        return instance;
    }

    InstanceProvider getInstanceProvider(final String providerName, InstanceProvider.SVIDType providerType,
            final String domainName, final String principalDomain, final String caller) {

        InstanceProvider instanceProvider = instanceProviderManager.getProvider(providerName, hostnameResolver, privateKeyStore);
        if (instanceProvider == null) {
            throw requestError("unable to get instance for provider: " + providerName,
                    caller, domainName, principalDomain);
        }

        if (instanceProvider.getSVIDType() != providerType) {
            throw requestError("invalid instance provider type for " + providerType + ": " + providerName,
                    caller, domainName, principalDomain);
        }
        return instanceProvider;
    }

    String getServiceX509KeySignerId(DomainData domainData, com.yahoo.athenz.zms.ServiceIdentity serviceIdentity,
            final String requestSignerKeyId) {
        String signerKeyId;
        if (serviceIdentity != null && !StringUtil.isEmpty(serviceIdentity.getX509CertSignerKeyId())) {
            signerKeyId = serviceIdentity.getX509CertSignerKeyId();
        } else {
            signerKeyId = domainData.getX509CertSignerKeyId();
        }
        return StringUtil.isEmpty(signerKeyId) ? requestSignerKeyId : signerKeyId;
    }

    String getServiceSshKeySignerId(DomainData domainData, com.yahoo.athenz.zms.ServiceIdentity serviceIdentity,
            final String requestSignerKeyId) {
        String signerKeyId;
        if (serviceIdentity != null && !StringUtil.isEmpty(serviceIdentity.getSshCertSignerKeyId())) {
            signerKeyId = serviceIdentity.getSshCertSignerKeyId();
        } else {
            signerKeyId = domainData.getSshCertSignerKeyId();
        }
        return StringUtil.isEmpty(signerKeyId) ? requestSignerKeyId : signerKeyId;
    }

    Set<String> createSshPrincipalsSet(final String attestedSshCertPrincipals, final String instancePrivateIp,
            final String clientIp) {
        Set<String> attestedSshCertPrincipalSet = new HashSet<>();
        if (!StringUtil.isEmpty(attestedSshCertPrincipals)) {
            attestedSshCertPrincipalSet.addAll(Arrays.asList(attestedSshCertPrincipals.split(",")));
        }
        if (!StringUtil.isEmpty(instancePrivateIp)) {
            attestedSshCertPrincipalSet.add(instancePrivateIp);
        }
        if (!StringUtil.isEmpty(clientIp)) {
            attestedSshCertPrincipalSet.add(clientIp);
        }
        return attestedSshCertPrincipalSet;
    }

    void insertWorkloadRecord(String cn, String provider, String certReqInstanceId, String sanIpStr, String hostName, Date certExpiryTime) {
        if (StringUtil.isEmpty(sanIpStr)) {
            return;
        }
        if (hostName == null) {
            hostName = cn + "." + sanIpStr;
            if (LOGGER.isDebugEnabled()) {
                LOGGER.debug("hostname is not set by agent, hence forming the hostname {} with domain.service {} and sanIpStr {} ..", hostName, cn, sanIpStr);
            }
        }
        WorkloadRecord workloadRecord;
        String[] sanIps = sanIpStr.split(",");
        for (String sanIp : sanIps) {
            workloadRecord = new WorkloadRecord();
            workloadRecord.setProvider(provider);
            workloadRecord.setIp(sanIp);
            workloadRecord.setInstanceId(certReqInstanceId);
            workloadRecord.setService(cn);
            workloadRecord.setHostname(hostName);
            workloadRecord.setCreationTime(new Date());
            workloadRecord.setUpdateTime(new Date());
            workloadRecord.setCertExpiryTime(certExpiryTime);
            if (!instanceCertManager.insertWorkloadRecord(workloadRecord)) {
                LOGGER.error("unable to insert workload record={}", workloadRecord);
            }
        }
    }

    void updateWorkloadRecord(String cn, String provider, String certReqInstanceId, String sanIpStr, String hostName, Date certExpiryTime) {
        if (StringUtil.isEmpty(sanIpStr)) {
            return;
        }
        if (hostName == null) {
            hostName = cn + "." + sanIpStr;
            if (LOGGER.isDebugEnabled()) {
                LOGGER.debug("hostname is not set by agent, hence forming the hostname {} with domain.service {} and sanIpStr {} ..", hostName, cn, sanIpStr);
            }
        }
        WorkloadRecord workloadRecord;
        String[] sanIps = sanIpStr.split(",");
        Date currDate = new Date();
        for (String sanIp : sanIps) {
            workloadRecord = new WorkloadRecord();
            workloadRecord.setProvider(provider);
            workloadRecord.setIp(sanIp);
            workloadRecord.setInstanceId(certReqInstanceId);
            workloadRecord.setService(cn);
            workloadRecord.setCreationTime(currDate);
            workloadRecord.setUpdateTime(currDate);
            workloadRecord.setCertExpiryTime(certExpiryTime);
            workloadRecord.setHostname(hostName);
            if (!instanceCertManager.updateWorkloadRecord(workloadRecord)) {
                LOGGER.error("unable to update workload record={}", workloadRecord);
            }
        }
    }

    String getInstanceRegisterQueryLog(final String provider, final String certReqInstanceId, final String hostname) {

        StringBuilder queryLog = new StringBuilder(256);
        queryLog.append("provider=");
        queryLog.append(provider);
        if (certReqInstanceId != null) {
            queryLog.append("&certReqInstanceId=");
            queryLog.append(certReqInstanceId);
        }
        if (hostname != null) {
            queryLog.append("&hostname=");
            queryLog.append(hostname);
        }
        return (queryLog.length() < 1024) ? queryLog.toString() : queryLog.substring(0, 1024);
    }

    SSHCertRecord generateSSHCertRecord(ResourceContext ctx, final String service, final String instanceId,
            final String privateIp) {

        // generate a ssh object for recording

        SSHCertRecord certRecord = new SSHCertRecord();
        certRecord.setService(service);
        certRecord.setInstanceId(instanceId);
        certRecord.setClientIP(ServletRequestUtil.getRemoteAddress(ctx.request()));
        if (StringUtil.isEmpty(privateIp)) {
            certRecord.setPrivateIP(certRecord.getClientIP());
        } else {
            certRecord.setPrivateIP(privateIp);
        }
        return certRecord;
    }

    InstanceConfirmation generateInstanceConfirmObject(ResourceContext ctx, final String provider,
            final String domain, final String service, final String attestationData,
            final String instanceId, final String instanceHostname, final String certHostname, X509CertRequest certReq,
            InstanceProvider.Scheme providerScheme, final String cloud, final Integer domainFeatureFlags,
            final Integer serviceFeatureFlags) {

        InstanceConfirmation instance = new InstanceConfirmation()
                .setAttestationData(attestationData)
                .setDomain(domain).setService(service).setProvider(provider);

        // we're going to include the hostnames and optional IP addresses
        // from the CSR for provider validation

        Map<String, String> attributes = new HashMap<>();
        attributes.put(InstanceProvider.ZTS_INSTANCE_ID, instanceId);
        attributes.put(InstanceProvider.ZTS_INSTANCE_CLIENT_IP, ServletRequestUtil.getRemoteAddress(ctx.request()));

        // if we have a cloud account setup for this domain, we're going
        // to include it in the optional attributes

        final String awsAccount = cloudStore.getAwsAccount(domain);
        if (awsAccount != null) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_AWS_ACCOUNT, awsAccount);
        }
        final String azureSubscription = cloudStore.getAzureSubscription(domain);
        if (azureSubscription != null) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_AZURE_SUBSCRIPTION, azureSubscription);
        }
        final String azureTenant = cloudStore.getAzureTenant(domain);
        if (azureTenant != null) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_AZURE_TENANT, azureTenant);
        }
        final String azureClient = cloudStore.getAzureClient(domain);
        if (azureClient != null) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_AZURE_CLIENT, azureClient);
        }
        final String gcpProject = cloudStore.getGCPProjectId(domain);
        if (gcpProject != null) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_GCP_PROJECT, gcpProject);
        }

        // include the hostname if one is specified

        if (!StringUtil.isEmpty(instanceHostname)) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_HOSTNAME, instanceHostname);
        }

        // we're going to include the principal if we have one in our request

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        if (principal != null) {
            attributes.put(InstanceProvider.ZTS_REQUEST_PRINCIPAL, principal.getFullName());
        }

        if (!StringUtil.isEmpty(cloud)) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_CLOUD, cloud);
        }

        // include the service and domain feature flags if available

        if (serviceFeatureFlags != null) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_SERVICE_FEATURE_FLAGS, Integer.toString(serviceFeatureFlags));
        }

        if (domainFeatureFlags != null) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_DOMAIN_FEATURE_FLAGS, Integer.toString(domainFeatureFlags));
        }

        // include all the attribute if the certificate request is provided
        // this will help the provider to make more informed decisions
        // certificate request could be null if the request is for jwt svid

        if (certReq != null) {
            attributes.put(InstanceProvider.ZTS_INSTANCE_SAN_DNS, String.join(",", certReq.getProviderDnsNames()));
            final List<String> certReqIps = certReq.getIpAddresses();
            if (certReqIps != null && !certReqIps.isEmpty()) {
                attributes.put(InstanceProvider.ZTS_INSTANCE_SAN_IP, String.join(",", certReqIps));
            }
            if (certHostname != null) {
                attributes.put(InstanceProvider.ZTS_INSTANCE_CERT_HOSTNAME, certHostname);
            }

            // we have verified our athenz and spiffe uris but we're going
            // to send them all to the provider in case provider wants
            // to do further verification with additional uris if any were
            // included in the csr

            final List<String> certUris = certReq.getUris();
            if (certUris != null && !certUris.isEmpty()) {
                attributes.put(InstanceProvider.ZTS_INSTANCE_SAN_URI, String.join(",", certUris));
            }

            // if this is a class based provider then we're also going
            // to provide the public key in the CSR

            if (providerScheme == InstanceProvider.Scheme.CLASS) {
                attributes.put(InstanceProvider.ZTS_INSTANCE_CSR_PUBLIC_KEY, Crypto.extractX509CSRPublicKey(certReq.getCertReq()));
            }
        }

        instance.setAttributes(attributes);
        return instance;
    }

    InstanceConfirmation newInstanceConfirmationForRegister(ResourceContext ctx, final String provider,
            final String domain, final String service, final String attestationData,
            final String instanceId, final String instanceHostname, X509CertRequest certReq,
            InstanceProvider.Scheme providerScheme, final String cloud,
            final Integer domainFeatureFlags, final Integer serviceFeatureFlags) {

        InstanceConfirmation instanceConfirmation = generateInstanceConfirmObject(ctx, provider,
                domain, service, attestationData, instanceId,
                instanceHostname, null, certReq, providerScheme, cloud,
                domainFeatureFlags, serviceFeatureFlags
        );

        // include the request cert attributes, if available

        X509Certificate[] certs = (X509Certificate[]) ctx.request().getAttribute(Http.JAVAX_CERT_ATTR);

        if (certs != null && certs.length != 0) {
            instanceConfirmation.getAttributes().put(InstanceProvider.ZTS_INSTANCE_CERT_ISSUER_DN,
                    X509CertUtils.extractIssuerDn(certs));
            instanceConfirmation.getAttributes().put(InstanceProvider.ZTS_INSTANCE_CERT_SUBJECT_DN,
                    X509CertUtils.extractSubjectDn(certs));
            instanceConfirmation.getAttributes().put(InstanceProvider.ZTS_INSTANCE_CERT_RSA_MOD_HASH,
                    X509CertUtils.hexKeyMod(certs, true));
            instanceConfirmation.getAttributes().put(InstanceProvider.ZTS_INSTANCE_CERT_HOSTNAME,
                    X509CertUtils.extractHostname(certs[0]));
        }

        return instanceConfirmation;
    }

    @Override
    public InstanceIdentity postInstanceRefreshInformation(ResourceContext ctx, String provider,
            String domain, String service, String instanceId, InstanceRefreshInformation info) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        validateRequest(ctx.request(), principalDomain, caller);
        validate(provider, TYPE_SERVICE_NAME, principalDomain, caller);
        validate(domain, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(service, TYPE_SIMPLE_NAME, principalDomain, caller);
        validate(instanceId, TYPE_PATH_ELEMENT, principalDomain, caller);
        validate(info, TYPE_INSTANCE_REFRESH_INFO, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case (e.g. domain, role,
        // policy, service, etc name)

        provider = provider.toLowerCase();
        domain = domain.toLowerCase();
        setRequestDomain(ctx, domain);
        service = service.toLowerCase();

        // before running any checks make sure it's coming from
        // an authorized ip address

        final String ipAddress = ServletRequestUtil.getRemoteAddress(ctx.request());
        if (!instanceCertManager.verifyInstanceCertIPAddress(provider, ipAddress)) {
            throw forbiddenError("Unknown IP: " + ipAddress + " for Provider: " + provider,
                    caller, domain, principalDomain);
        }

        // get our domain object and validate the service is correctly registered

        DomainData domainData = dataStore.getDomainData(domain);
        if (domainData == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("Domain not found: " + domain, caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        com.yahoo.athenz.zms.ServiceIdentity serviceIdentity = validateInstanceServiceIdentity(domainData,
                ResourceUtils.serviceResourceName(domain, service), caller);

        // we are going to get two use cases here. client asking for:
        // * x509 cert (optionally with ssh certificate)
        // * only ssh certificate
        // both CSRs are marked as optional so we need to make sure
        // at least one of the CSRs is provided

        final String x509Csr = convertEmptyStringToNull(info.getCsr());
        final String sshCsr = convertEmptyStringToNull(info.getSsh());

        if (x509Csr == null && sshCsr == null && info.getSshCertRequest() == null) {
            throw requestError("no csr provided", caller, domain, principalDomain);
        }

        // make sure the credentials match to whatever the request is

        Principal principal = ((RsrcCtxWrapper) ctx).principal();
        final String principalName = domain + "." + service;
        if (!principalName.equals(principal.getFullName())) {
            throw requestError("Principal mismatch: " + principalName + " vs. " +
                    principal.getFullName(), caller, domain, principalDomain);
        }

        Authority authority = principal.getAuthority();

        // we only support services that already have certificates

        if (!(authority instanceof CertificateAuthority)) {
            throw requestError("Unsupported authority for TLS Certs: " +
                    authority.toString(), caller, domain, principalDomain);
        }

        // first we need to make sure that the provider has been
        // authorized in Athenz to bootstrap/launch instances

        Principal providerService = createPrincipalForName(provider, principalDomain, caller);
        StringBuilder errorMsg = new StringBuilder(256);

        if (!instanceCertManager.authorizeLaunch(providerService, domain, service, errorMsg)) {
            throw forbiddenError(errorMsg.toString(), caller, domain, principalDomain);
        }

        // retrieve the certificate that was used for authentication

        X509Certificate cert = principal.getX509Certificate();

        InstanceIdentity identity;
        if (x509Csr != null) {
            identity = processProviderX509RefreshRequest(ctx, domainData, principal, domain, service,
                    provider, instanceId, info, cert, serviceIdentity, caller);
        } else {
            identity = processProviderSSHRefreshRequest(domainData, principal, domain, provider, instanceId,
                    sshCsr, info, serviceIdentity, caller);
        }

        fillAthenzJWKConfig(ctx, info.getAthenzJWK(), info.getAthenzJWKModified(), identity);

        return identity;
    }

    protected void fillAthenzJWKConfig(ResourceContext ctx, Boolean athenzConf, Timestamp clientModified,
                                       InstanceIdentity identity) {

        if (Boolean.TRUE == athenzConf) {
            AthenzJWKConfig athenzJWK = getAthenzJWKConfig(ctx);

            // fill the athenz jwk config only if client timestamp is not specified
            // or older than current configuration

            if (clientModified == null || (clientModified.millis() < athenzJWK.getModified().millis())) {
                identity.setAthenzJWK(athenzJWK);
            }
        }
    }

    InstanceIdentity processProviderX509RefreshRequest(ResourceContext ctx, DomainData domainData,
            final Principal principal, final String domain, final String service, final String provider,
            final String instanceId, InstanceRefreshInformation info, X509Certificate cert,
            com.yahoo.athenz.zms.ServiceIdentity serviceIdentity, final String caller) {

        // parse and validate our CSR

        final String principalDomain = principal.getDomain();
        X509ServiceCertRequest certReq;
        try {
            certReq = new X509ServiceCertRequest(info.getCsr(), spiffeUriManager, certificateDataValidator);
            certReq.setEmailValidator(certEmailValidator);
        } catch (CryptoException ex) {
            throw requestError("unable to parse PKCS10 CSR", caller, domain, principalDomain);
        }

        final String serviceDnsSuffix = domainData.getCertDnsDomain();
        final DataCache athenzSysDomainCache = dataStore.getDataCache(ServerCommonConsts.ATHENZ_SYS_DOMAIN);

        StringBuilder errorMsg = new StringBuilder(256);
        if (!certReq.validate(domain, service, provider, validCertSubjectOrgValues, athenzSysDomainCache,
                serviceDnsSuffix, info.getHostname(), info.getHostCnames(), hostnameResolver,
                info.getNamespace(), validateCertUriSchemes, errorMsg)) {
            throw requestError("CSR validation failed - " + errorMsg,
                    caller, domain, principalDomain);
        }

        // validate that the instance id in csr matches to what is
        // specified in the uri and in the principal's certificate

        if (!certReq.validateInstanceId(instanceId, cert)) {
            throw requestError("CSR validation failed - instance id mismatch",
                    caller, domain, principalDomain);
        }

        // Extract Hostname in the certificate to be passed onto the provider

        String certHostname = X509CertUtils.extractItemFromURI(Crypto.extractX509CertURIs(cert),
                ZTSConsts.ZTS_CERT_HOSTNAME_URI);

        // validate attestation data is included in the request

        InstanceProvider instanceProvider = instanceProviderManager.getProvider(provider, hostnameResolver, privateKeyStore);
        if (instanceProvider == null) {
            throw requestError("unable to get instance for provider: " + provider,
                    caller, domain, principalDomain);
        }

        InstanceConfirmation instance = generateInstanceConfirmObject(ctx, provider,
                domain, service, info.getAttestationData(), instanceId, info.getHostname(), certHostname,
                certReq, instanceProvider.getProviderScheme(), info.getCloud(),
                domainData.getFeatureFlags(),
                serviceIdentity != null ? serviceIdentity.getFeatureFlags() : null);

        // Store sanIP from CSR in a variable since instance attributes go through bunch of manipulations.
        // This is used to derive workload information from identity

        String sanIpStrForWorkloadStore = InstanceUtils.getInstanceProperty(instance.getAttributes(),
                InstanceProvider.ZTS_INSTANCE_SAN_IP);

        // make sure to close our provider when its no longer needed

        Object timerProviderMetric = metric.startTiming("providerrefresh_timing", provider, null,
                null, null, Metric.TimerMetricType.PROVIDER_LATENCY);
        int providerStatusCode = ResourceException.OK;
        try {
            instance = instanceProvider.refreshInstance(instance);
        } catch (ProviderResourceException ex) {
            metric.increment("providerconfirm_failure", domain, provider);
            providerStatusCode = (ex.getCode() == ProviderResourceException.GATEWAY_TIMEOUT) ?
                    ResourceException.GATEWAY_TIMEOUT : ResourceException.FORBIDDEN;
            throw error(providerStatusCode, getExceptionMsg("unable to verify attestation data: ", ctx, ex,
                    info.getHostname()), caller, domain, principalDomain);
        } catch (Exception ex) {
            metric.increment("providerconfirm_failure", domain, provider);
            providerStatusCode = ResourceException.FORBIDDEN;
            throw forbiddenError(getExceptionMsg("unable to verify attestation data: ", ctx, ex, info.getHostname()),
                    caller, domain, principalDomain);
        } finally {
            metric.stopTiming(timerProviderMetric, provider, null, null, providerStatusCode, null);
            closeInstanceProvider(instanceProvider);
        }
        metric.increment("providerconfirm_success", domain, provider);

        // determine what type of certificate the provider is authorizing
        // this instance to refresh - possible values are: server, client or
        // null (indicating both client and server). Additionally, we're
        // going to see if the provider wants to impose an expiry time
        // though the certificate signer might decide to ignore that
        // request and override it with its own value. Other optional
        // attributes we get back from the provider include whether or
        // not the certs can be refreshed or ssh certs can be requested

        String certUsage = null;
        String certSubjectOU = null;
        String instancePrivateIp = null;
        int certExpiryTime = 0;
        boolean sshCertAllowed = false;
        boolean certRefreshCheck = true;
        String attestedSshCertPrincipals = null;

        Map<String, String> instanceAttrs = instance.getAttributes();
        if (instanceAttrs != null) {
            certUsage = instanceAttrs.remove(InstanceProvider.ZTS_CERT_USAGE);
            instancePrivateIp = instanceAttrs.remove(InstanceProvider.ZTS_INSTANCE_PRIVATE_IP);
            certExpiryTime = ZTSUtils.parseInt(instanceAttrs.remove(InstanceProvider.ZTS_CERT_EXPIRY_TIME), 0);
            certRefreshCheck = ZTSUtils.parseBoolean(instanceAttrs.remove(InstanceProvider.ZTS_CERT_REFRESH), true);
            certSubjectOU = instanceAttrs.remove(InstanceProvider.ZTS_CERT_SUBJECT_OU);
            sshCertAllowed = ZTSUtils.parseBoolean(instanceAttrs.remove(InstanceProvider.ZTS_CERT_SSH), false);
            attestedSshCertPrincipals = instanceAttrs.remove(InstanceProvider.ZTS_ATTESTED_SSH_CERT_PRINCIPALS);
        }
        Map<String, String> certSignerAttrs = InstanceUtils.extractCertSignerAttributes(instanceAttrs);

        // validate the CSR subject ou field. We're doing this check here
        // because the provider can tell us what the ou field should be

        if (verifyCertSubjectOU && !certReq.validateSubjectOUField(provider, certSubjectOU,
                validCertSubjectOrgUnitValues)) {
            throw requestError("CSR Subject OrgUnit validation failed", caller, domain, principalDomain);
        }

        // validate that the tenant domain/service matches to the values
        // in the cert record when it was initially issued

        final String principalName = principal.getFullName();

        // if the provider allows the certs to be refreshed then we need
        // to extract our instance certificate record to make sure it
        // hasn't been revoked already

        X509CertRecord x509CertRecord = null;
        if (certRefreshCheck) {
            x509CertRecord = getValidatedX509CertRecord(ctx, provider, instanceId,
                principalName, cert, caller, domain, principalDomain, info.getHostname());
        }

        if (x509CertRecord != null && x509CertRecord.getClientCert()) {
            certUsage = InstanceProvider.ZTS_CERT_USAGE_CLIENT;
        }

        // update the expiry time if one is provided in the request

        certExpiryTime = getServiceCertRequestExpiryTime(certExpiryTime, info.getExpiryTime(),
                domainData.getServiceCertExpiryMins());

        // generate identity with the certificate

        Priority priority = ZTSUtils.getCertRequestPriority(cert.getNotBefore(), cert.getNotAfter());
        Object timerX509CertMetric = metric.startTiming("certsignx509_timing", null, principalDomain);
        InstanceIdentity identity = instanceCertManager.generateIdentity(provider, null, info.getCsr(),
                principalName, certUsage, certExpiryTime, priority,
                getServiceX509KeySignerId(domainData, serviceIdentity, validateCertSignerKeyId(info.getX509CertSignerKeyId())),
                certSignerAttrs);
        metric.stopTiming(timerX509CertMetric, null, principalDomain);

        if (identity == null) {
            throw serverError("unable to generate identity", caller, domain, principalDomain);
        }

        // if we're asked then we should also generate an ssh certificate for the instance as well.
        // for instance based ssh certificates, we do not pass any principal details.

        if (sshCertAllowed) {
            Object timerSSHCertMetric = metric.startTiming("certsignssh_timing", null, principalDomain);

            // generate an ssh object for recording

            Set<String> attestedSshCertPrincipalSet = createSshPrincipalsSet(attestedSshCertPrincipals,
                    instancePrivateIp, ServletRequestUtil.getRemoteAddress(ctx.request()));
            SSHCertRecord certRecord = generateSSHCertRecord(ctx, domain + "." + service, instanceId,
                    instancePrivateIp);
            instanceCertManager.generateSSHIdentity(null, identity, info.getHostname(), info.getSsh(),
                    info.getSshCertRequest(), certRecord, ZTSConsts.ZTS_SSH_HOST, true, attestedSshCertPrincipalSet,
                    getServiceSshKeySignerId(domainData, serviceIdentity, info.getSshCertSignerKeyId()));
            metric.stopTiming(timerSSHCertMetric, null, principalDomain);
        }

        // set the other required attributes in the identity object

        identity.setAttributes(instanceAttrs);
        identity.setProvider(provider);
        identity.setInstanceId(instanceId);

        // need to update our cert record with new certificate details

        X509Certificate newCert = Crypto.loadX509Certificate(identity.getX509Certificate());
        final String certSerialNumber = newCert.getSerialNumber().toString();
        final String reqIp = ServletRequestUtil.getRemoteAddress(ctx.request());

        if (x509CertRecord != null) {

            // if our current IP or hostname has changed, we'll mark
            // the record as svc data updated

            processCertRecordChange(x509CertRecord, reqIp, info.getHostname());

            // now let's update our record

            x509CertRecord.setCurrentSerial(certSerialNumber);
            x509CertRecord.setCurrentIP(reqIp);
            x509CertRecord.setCurrentTime(new Date());
            x509CertRecord.setExpiryTime(newCert.getNotAfter());
            x509CertRecord.setHostName(info.getHostname());

            // we must be able to update our record db otherwise we will
            // not be able to validate the refresh request next time

            if (!instanceCertManager.updateX509CertRecord(x509CertRecord)) {
                throw serverError("unable to update cert db", caller, domain, principalDomain);
            }
        }

        if (enableWorkloadStore && !athenzSysDomainCache.isWorkloadStoreExcludedProvider(provider)) {
            // workloads store update is on best-effort basis. No errors are thrown if the op is not successful.
            updateWorkloadRecord(AthenzUtils.getPrincipalName(domain, service), provider, instanceId,
                    sanIpStrForWorkloadStore, info.getHostname(), newCert.getNotAfter());
        }

        // log our certificate

        instanceCertManager.logX509Cert(principal, reqIp, provider, instanceId, newCert);

        // if we're asked to return an NToken in addition to ZTS Certificate
        // then we'll generate one and include in the identity object

        if (info.getToken() == Boolean.TRUE) {
            ServerPrivateKey privateKey = getServerPrivateKey(keyAlgoForProprietaryObjects);
            PrincipalToken svcToken = new PrincipalToken.Builder("S1", domain, service)
                .expirationWindow(svcTokenTimeout).keyId(privateKey.getId()).host(serverHostName)
                .ip(ServletRequestUtil.getRemoteAddress(ctx.request()))
                .keyService(ZTSConsts.ZTS_SERVICE).build();
            svcToken.sign(privateKey.getKey());
            identity.setServiceToken(svcToken.getSignedToken());
        }

        return identity;
    }

    void processCertRecordChange(X509CertRecord x509CertRecord, final String reqIp, final String hostname) {
        if (certRecordChanged(x509CertRecord.getCurrentIP(), reqIp) || certRecordChanged(x509CertRecord.getHostName(), hostname)) {
            x509CertRecord.setSvcDataUpdateTime(new Date());
        }
    }

    boolean certRecordChanged(final String value1, final String value2) {
        return ((value1 == null && value2 != null) || (value1 != null && !value1.equals(value2)));
    }

    InstanceIdentity processProviderSSHRefreshRequest(DomainData domainData, final Principal principal,
            final String domain, final String provider, final String instanceId, final String sshCsr,
            InstanceRefreshInformation info, com.yahoo.athenz.zms.ServiceIdentity serviceIdentity,
            final String caller) {

        final String principalName = principal.getFullName();
        final String principalDomain = principal.getDomain();

        // generate identity with the ssh certificate

        InstanceIdentity identity = new InstanceIdentity().setName(principalName);
        Object timerSSHCertMetric = metric.startTiming("certsignssh_timing", null, principalDomain);
        if (!instanceCertManager.generateSSHIdentity(principal, identity, null, sshCsr, info.getSshCertRequest(),
                null, ZTSConsts.ZTS_SSH_USER, true, Collections.emptySet(),
                getServiceSshKeySignerId(domainData, serviceIdentity, info.getSshCertSignerKeyId()))) {
            throw serverError("unable to generate ssh identity", caller, domain, principalDomain);
        }
        metric.stopTiming(timerSSHCertMetric, null, principalDomain);

        // set the other required attributes in the identity object

        identity.setProvider(provider);
        identity.setInstanceId(instanceId);

        return identity;
    }

    int getServiceCertRequestExpiryTime(int providerExpiryTime, Integer reqExpiryTime, Integer domainServiceExpiryMins) {

        // first let's determine the expiry time for the certificate
        // based on the request and the provider values

        int certExpiryTime = getServiceCertProviderRequestExpiryTime(providerExpiryTime, reqExpiryTime);

        // now we're going to make sure that the expiry time is not
        // higher than the configured value for the domain if one is
        // configured

        if (domainServiceExpiryMins != null && domainServiceExpiryMins > 0) {
            if (certExpiryTime == 0 || certExpiryTime > domainServiceExpiryMins) {
                certExpiryTime = domainServiceExpiryMins;
            }
        }

        // finally if the value is 0 then we're going to use the
        // server configured default value

        if (certExpiryTime == 0) {
            certExpiryTime = serviceCertDefaultExpiryMins.get();
        }

        return certExpiryTime;
    }

    int getServiceCertProviderRequestExpiryTime(int providerExpiryTime, Integer reqExpiryTime) {

        if (reqExpiryTime == null || reqExpiryTime <= 0) {
            return providerExpiryTime;
        }

        // we already verified that reqExpiryTime is not negative
        // so if we certExpiryTime is 0, we'll just return that value

        if (providerExpiryTime == 0) {
            return reqExpiryTime;
        } else {
            return reqExpiryTime < providerExpiryTime ? reqExpiryTime : providerExpiryTime;
        }
    }

    X509CertRecord getValidatedX509CertRecord(ResourceContext ctx, final String provider,
            final String instanceId, final String principalName, X509Certificate cert,
            final String caller, final String requestDomain, final String principalDomain,
            final String hostName) {

        // extract our instance certificate record to make sure it
        // hasn't been revoked already

        X509CertRecord x509CertRecord = instanceCertManager.getX509CertRecord(provider,
                instanceId, principalName);
        if (x509CertRecord == null) {

            // if the record is not present check to see if we're in recovery
            // mode where if the certificate was issued before the configured
            // time we're going to assume it is valid and we'll just create
            // an object based on the configured details

            if (cert.getNotBefore().getTime() < x509CertRefreshResetTime.get()) {
                x509CertRecord = insertX509CertRecord(ctx, principalName, provider, instanceId,
                        cert.getSerialNumber().toString(), false, cert.getNotAfter(), hostName);
            }

            if (x509CertRecord == null) {
                throw forbiddenError("Unable to find certificate record", caller, requestDomain, principalDomain);
            }
        }

        if (!principalName.equals(x509CertRecord.getService())) {
            throw requestError("service name mismatch - csr: " + principalName +
                    " cert db: " + x509CertRecord.getService(), caller, requestDomain, principalDomain);
        }

        // now we need to make sure the serial number for the certificate
        // matches to what we had issued previously. If we have a mismatch
        // then we're going to revoke this instance as it has been possibly
        // compromised

        String serialNumber = cert.getSerialNumber().toString();
        if (x509CertRecord.getCurrentSerial().equals(serialNumber)) {

            // update the record to mark current as previous
            // and we'll update the current set with our existing
            // details

            x509CertRecord.setPrevIP(x509CertRecord.getCurrentIP());
            x509CertRecord.setPrevTime(x509CertRecord.getCurrentTime());
            x509CertRecord.setPrevSerial(x509CertRecord.getCurrentSerial());

        } else if (!x509CertRecord.getPrevSerial().equals(serialNumber)) {

            // check to see if we're in recovery/migration mode in which
            // case the instance refreshed multiple times in a short period
            // and hit both old and new systems thus the sequence is no longer
            // valid - in this case we're going to not revoke since when
            // refreshed again next time, if this is truly invalid, we'll
            // revoke it at that time

            if (cert.getNotBefore().getTime() > x509CertRefreshResetTime.get()) {
                revokeCertificateRefresh(principalName, serialNumber, x509CertRecord);
                throw forbiddenError("Certificate revoked", caller, requestDomain, principalDomain);
            }
        }

        x509CertRecord.setSiaProvider(ServletRequestUtil.getSiaProvider(ctx.request()));
        return x509CertRecord;
    }

    void revokeCertificateRefresh(final String principalName, final String serialNumber,
            X509CertRecord x509CertRecord) {

        // we have a mismatch for both current and previous serial
        // numbers so we're going to revoke it

        LOGGER.error("Revoking certificate refresh for cn: {} instance id: {}, current serial: {}, previous serial: {}, cert serial: {}",
                principalName, x509CertRecord.getInstanceId(), x509CertRecord.getCurrentSerial(),
                x509CertRecord.getPrevSerial(), serialNumber);

        x509CertRecord.setPrevSerial("-1");
        x509CertRecord.setCurrentSerial("-1");

        instanceCertManager.updateX509CertRecord(x509CertRecord);
    }

    @Override
    public void deleteInstanceIdentity(ResourceContext ctx, String provider,
            String domain, String service, String instanceId) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        validateRequest(ctx.request(), principalDomain, caller);
        validate(provider, TYPE_SERVICE_NAME, principalDomain, caller);
        validate(domain, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(service, TYPE_SIMPLE_NAME, principalDomain, caller);
        validate(instanceId, TYPE_PATH_ELEMENT, principalDomain, caller);

        // validate principal object to make sure we're not
        // processing a role identity and instead we require
        // a service identity

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        validatePrincipalNotRoleIdentity(principal, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case (e.g. domain, role,
        // policy, service, etc name)

        provider = provider.toLowerCase();
        domain = domain.toLowerCase();
        setRequestDomain(ctx, domain);
        service = service.toLowerCase();

        // There are two possible authorization checks for this endpoint:
        // 1) provider itself: if the identity of the caller is the provider itself
        // then the provider is notifying ZTS that the instance was deleted
        // 2) domain admin: authorize("delete", "{domain}:instance.{instanceId}")
        // the authorized user can remove the instance record from the datastore

        final String resource = domain + ":instance." + instanceId;
        if (!(provider.equals(principal.getFullName()) || authorizer.access("delete", resource, principal, null))) {
            throw forbiddenError("principal not authorized to delete the requested instance record",
                    caller, domain, principalDomain);
        }

        // remove the cert record for this instance

        instanceCertManager.deleteX509CertRecord(provider, instanceId, domain + "." + service);
    }

    @Deprecated
    @Override
    public Identity postInstanceRefreshRequest(ResourceContext ctx, String domain,
            String service, InstanceRefreshRequest req) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domain, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(service, TYPE_SIMPLE_NAME, principalDomain, caller);
        validate(req, TYPE_INSTANCE_REFRESH_REQUEST, principalDomain, caller);

        // validate principal object to make sure we're not
        // processing a role identity and instead we require
        // a service identity

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        validatePrincipalNotRoleIdentity(principal, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case (e.g. domain, role,
        // policy, service, etc name)

        domain = domain.toLowerCase();
        setRequestDomain(ctx, domain);
        service = service.toLowerCase();

        // make sure the credentials match to whatever the request is

        String fullServiceName = domain + "." + service;
        final String principalName = principal.getFullName();
        boolean userRequest = false;

        if (!fullServiceName.equals(principalName)) {

            // if this not a match then we're going to allow the operation
            // only if the principal has been authorized to manage
            // services within the given domain

            try {
                userRequest = authorizer.access("update", domain + ":service", principal, null);
            } catch (ResourceException ex) {
                LOGGER.error("postInstanceRefreshRequest: access check failure for {}: {}",
                        principalName, ex.getMessage());
            }

            if (!userRequest) {
                throw requestError("Principal mismatch: " + fullServiceName + " vs. " +
                        principalName, caller, domain, principalDomain);
            }
        }

        // need to verify (a) it's not a user and (b) the public key for the request
        // must match what's in the CSR. Personal domain users cannot get personal
        // TLS certificates from ZTS

        if (userDomain.equalsIgnoreCase(domain)) {
            throw requestError("TLS Certificates require ServiceTokens: " +
                    fullServiceName, caller, domain, principalDomain);
        }

        // determine if this is a refresh or initial request

        final Authority authority = principal.getAuthority();
        boolean refreshOperation = (!userRequest && (authority instanceof CertificateAuthority));

        // retrieve the public key for the request for verification

        final String keyId = userRequest || refreshOperation ? req.getKeyId() : principal.getKeyId();
        String publicKey = dataStore.getPublicKey(domain, service, keyId);
        if (publicKey == null) {
            throw requestError("Unable to retrieve public key for " + fullServiceName +
                    " with key id: " + keyId, caller, domain, principalDomain);
        }

        // validate that the cn and public key match to the provided details

        X509ServiceCertRequest x509CertReq;
        try {
            x509CertReq = new X509ServiceCertRequest(req.getCsr(), spiffeUriManager, certificateDataValidator);
            x509CertReq.setEmailValidator(certEmailValidator);
        } catch (CryptoException ex) {
            throw requestError("Unable to parse PKCS10 certificate request",
                    caller, domain, principalDomain);
        }

        final PKCS10CertificationRequest certReq = x509CertReq.getCertReq();
        if (!ZTSUtils.verifyCertificateRequest(certReq, domain, service)) {
            throw requestError("Invalid CSR - data mismatch", caller, domain, principalDomain);
        }

        // validate that the csr contains a valid subject O field

        if (!x509CertReq.validateSubjectOField(validCertSubjectOrgValues)) {
            throw requestError("Invalid CSR - invalid Subject O field", caller, domain, principalDomain);
        }

        // validate the CSR subject ou field

        if (verifyCertSubjectOU && !x509CertReq.validateSubjectOUField(null, null,
                validCertSubjectOrgUnitValues)) {
            throw requestError("Invalid CSR - invalid Subject OU field", caller, domain, principalDomain);
        }

        // verify that the public key in the csr matches to the service
        // public key registered in Athenz

        if (!x509CertReq.validatePublicKeys(publicKey)) {
            throw requestError("Invalid CSR - public key mismatch", caller, domain, principalDomain);
        }

        // verify the IP address in the request matches where the connection
        // is coming from

        final String ipAddress = ServletRequestUtil.getRemoteAddress(ctx.request());
        if (verifyCertRequestIP && !x509CertReq.validateIPAddress(ipAddress)) {
            throw requestError("Invalid CSR - IP address mismatch", caller, domain, principalDomain);
        }

        // verify the spiffe uri specified in the request is valid

        if (!x509CertReq.validateSpiffeURI(domain, service, req.getNamespace())) {
            throw requestError("Invalid CSR - spiffe uri mismatch", caller, domain, principalDomain);
        }

        // if this is not a user request and the principal authority is the
        // certificate authority then we're refreshing our certificate as
        // opposed to requesting a new one for the service so we're going
        // to do further validation based on the certificate we authenticated

        if (refreshOperation) {
            ServiceX509RefreshRequestStatus status =  validateServiceX509RefreshRequest(principal,
                    x509CertReq, ipAddress);
            if (status == ServiceX509RefreshRequestStatus.IP_NOT_ALLOWED) {
                throw forbiddenError("IP not allowed for refresh: " + ipAddress,
                        caller, domain, principalDomain);
            }
            if (status != ServiceX509RefreshRequestStatus.SUCCESS) {
                throw requestError("Request validation failed: " + status,
                        caller, domain, principalDomain);
            }
        }

        // generate identity with the certificate

        int expiryTime = req.getExpiryTime() != null ? req.getExpiryTime() : 0;
        final String signerKeyId = getPrincipalDomainSignerKeyId(null, domain, service,
                validateCertSignerKeyId(req.getX509CertSignerKeyId()), true);
        Identity identity = ZTSUtils.generateIdentity(instanceCertManager, null, null, req.getCsr(),
                fullServiceName, null, expiryTime, signerKeyId);
        if (identity == null) {
            throw serverError("Unable to generate identity", caller, domain, principalDomain);
        }
        identity.setCaCertBundle(instanceCertManager.getX509CertificateSigner(null, signerKeyId));

        // log our certificate

        instanceCertManager.logX509Cert(principal, ipAddress, ZTSConsts.ZTS_SERVICE,
                ZTSUtils.extractCertReqInstanceId(certReq),
                Crypto.loadX509Certificate(identity.getCertificate()));

        return identity;
    }

    ServiceX509RefreshRequestStatus validateServiceX509RefreshRequest(final Principal principal,
            final X509CertRequest certReq, final String ipAddress) {

        // retrieve the certificate that was used for authentication
        // and verify that the dns names in the certificate match to
        // the values specified in the CSR

        X509Certificate cert = principal.getX509Certificate();
        if (!certReq.validateDnsNames(cert)) {
            return ServiceX509RefreshRequestStatus.DNS_NAME_MISMATCH;
        }

        // validate that the certificate and csr both are based
        // on the same public key

        if (!certReq.validatePublicKeys(cert)) {
            return ServiceX509RefreshRequestStatus.PUBLIC_KEY_MISMATCH;
        }

        // finally verify that the ip address is in the allowed range

        if (!instanceCertManager.verifyCertRefreshIPAddress(ipAddress)) {
            return ServiceX509RefreshRequestStatus.IP_NOT_ALLOWED;
        }

        return ServiceX509RefreshRequestStatus.SUCCESS;
    }

    @Override
    public Response postSSHCertRequest(ResourceContext ctx, SSHCertRequest certRequest) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        validateRequest(ctx.request(), principalDomain, caller);
        validate(certRequest, TYPE_SSH_CERT_REQUEST, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case (e.g. domain, role,
        // policy, service, etc name)

        AthenzObject.SSH_CERT_REQUEST.convertToLowerCase(certRequest);

        // get our principal and domain values

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        final String domainName = principal.getDomain();
        setRequestDomain(ctx, domainName);

        // generate our certificate. the ssh signer interface throws
        // rest ResourceExceptions, so we'll catch and log those

        SSHCertificates certs;
        try {
            final String signerKeyId = getPrincipalDomainSignerKeyId(null, domainName, principal.getName(), null, false);
            certs = instanceCertManager.generateSSHCertificates(principal, certRequest, signerKeyId);
        } catch (ResourceException ex) {
            throw error(ex.getCode(), ex.getMessage(), caller, domainName, principalDomain);
        }

        return Response.status(ResourceException.CREATED).entity(certs).build();
    }

    @Override
    public ExternalCredentialsResponse postExternalCredentialsRequest(ResourceContext ctx, String provider,
            String domainName, ExternalCredentialsRequest extCredsRequest) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);
        validate(extCredsRequest, TYPE_EXTERNAL_CREDENTIALS_REQUEST, principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(provider, TYPE_SIMPLE_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case

        domainName = domainName.toLowerCase();
        provider = provider.toLowerCase();
        extCredsRequest.setClientId(extCredsRequest.getClientId().toLowerCase());

        // before doing anything verify that our provider is valid

        ExternalCredentialsProvider externalCredentialsProvider = externalCredentialsManager.getProvider(provider);
        if (externalCredentialsProvider == null) {
            throw requestError("Invalid external credentials provider: " + provider, caller, domainName, principalDomain);
        }

        // make sure we have a valid set of attributes

        Map<String, String> extCredsAttributes = extCredsRequest.getAttributes();
        if (extCredsAttributes == null) {
            throw requestError("Missing credentials attributes", caller, domainName, principalDomain);
        }

        // first we need to get our id token for our external credentials
        // so we'll verify that we have either scope or role name specified
        // in our request

        String athenzRoleName = extCredsAttributes.get(ZTSConsts.ZTS_EXTERNAL_ATTR_ROLE_NAME);
        if (!StringUtil.isEmpty(athenzRoleName)) {
            validate(athenzRoleName, TYPE_ENTITY_NAME, principalDomain, caller);
            athenzRoleName = athenzRoleName.toLowerCase();
        }

        String athenzScope = extCredsAttributes.get(ZTSConsts.ZTS_EXTERNAL_ATTR_SCOPE);
        if (StringUtil.isEmpty(athenzRoleName) && StringUtil.isEmpty(athenzScope)) {
            throw requestError("Either athenzRoleName or athenzScope must be specified", caller, domainName, principalDomain);
        }

        boolean fullArn = true;
        final String fullArnValue = extCredsAttributes.get(ZTSConsts.ZTS_EXTERNAL_ATTR_FULL_ARN);
        if (!StringUtil.isEmpty(fullArnValue)) {
            fullArn = Boolean.parseBoolean(fullArnValue);
        }

        boolean allScopePresent = false;
        final String allScopePresentValue = extCredsAttributes.get(ZTSConsts.ZTS_EXTERNAL_ATTR_ALL_SCOPE_PRESENT);
        if (!StringUtil.isEmpty(allScopePresentValue)) {
            allScopePresent = Boolean.parseBoolean(allScopePresentValue);
        }

        // get our principal's name

        final Principal principal = ((RsrcCtxWrapper) ctx).principal();
        String principalName = principal.getFullName();

        // verify we have a valid client id

        final String clientIdDomain = AthenzUtils.extractPrincipalDomainName(extCredsRequest.getClientId());
        if (clientIdDomain == null) {
            throw requestError("Invalid client id", caller, principal.getDomain(), principalDomain);
        }
        setRequestDomain(ctx, clientIdDomain);

        // first retrieve our domain data object from the cache

        DataCache data = dataStore.getDataCache(clientIdDomain);
        if (data == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("No such domain: " + clientIdDomain, caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // our scopes are space separated list of values. We'll auto generate
        // our scope and include openid since we need an id token.

        final String scope = StringUtil.isEmpty(athenzScope) ?
                "openid " + ResourceUtils.roleResourceName(domainName, athenzRoleName) : athenzScope;
        IdTokenScope tokenScope = new IdTokenScope(scope);

        // check if the authorized service domain matches to the
        // requested domain name

        checkRoleTokenAuthorizedServiceRequest(principal, clientIdDomain, caller);

        // validate principal object to make sure we're not
        // processing a role identity, and instead we require
        // a service identity

        validatePrincipalNotRoleIdentity(principal, caller);

        // now let's process our requests and see if we need to extract
        // either groups or roles for our response

        List<String> idTokenGroups = processIdTokenRoles(principalName, tokenScope,
                clientIdDomain, fullArn, allScopePresent, principalDomain, caller);

        long iat = System.currentTimeMillis() / 1000;

        IdToken idToken = new IdToken();
        idToken.setVersion(1);
        final String issuerOption = extCredsAttributes.get(ZTSConsts.ZTS_EXTERNAL_ATTR_ISSUER_OPTION);
        idToken.setIssuer(issuerResolver.getIDTokenIssuer(ctx.request(), issuerOption));
        idToken.setNonce(Crypto.randomSalt());
        idToken.setIssueTime(iat);
        idToken.setAuthTime(iat);
        idToken.setExpiryTime(iat + idTokenMaxTimeout);
        idToken.setPrincipalIssuer(principal.getIssuerIdentity());

        IdTokenSigner idTokenSigner = new IdTokenSigner() {
            @Override public String sign(IdToken idToken, String keyType) {
                ServerPrivateKey signPrivateKey = getSignPrivateKey(keyType);
                return idToken.getSignedToken(signPrivateKey.getKey(), signPrivateKey.getId(),
                                              signPrivateKey.getAlgorithm());
            }
        };

        DomainDetails domainDetails = new DomainDetails().setName(domainName)
                .setGcpProjectId(cloudStore.getGCPProjectId(domainName))
                .setGcpProjectNumber(cloudStore.getGCPProjectNumber(domainName))
                .setAwsAccount(cloudStore.getAwsAccount(domainName))
                .setAzureSubscription(cloudStore.getAzureSubscription(domainName))
                .setAzureTenant(cloudStore.getAzureTenant(domainName))
                .setAzureClient(cloudStore.getAzureClient(domainName));
        try {
            return externalCredentialsProvider.getCredentials(principal, domainDetails, idTokenGroups,
                    idToken, idTokenSigner, extCredsRequest);
        } catch (ServerResourceException ex) {
            throw forbiddenError(ex.getMessage(), caller, domainName, principalDomain);
        }
    }

    @Override
    public JWKList getJWKList(ResourceContext ctx, Boolean rfc, String service) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateOIDCRequest(ctx.request(), principalDomain, caller);
        Boolean rfcOption = jwtCurveRfcSupportOnly ? Boolean.TRUE : rfc;
        if (ServerCommonConsts.ZMS_SERVICE.equals(service)) {
            return dataStore.getZmsJWKList(rfcOption);
        } else {
            return dataStore.getZtsJWKList(rfcOption);
        }
    }

    long getSvcTokenExpiryTime(Integer expiryTime) {

        long requestedValue = (expiryTime != null) ? expiryTime : ZTS_NTOKEN_DEFAULT_EXPIRY;
        if (requestedValue <= 0) {
            requestedValue = ZTS_NTOKEN_DEFAULT_EXPIRY;
        } else if (requestedValue > ZTS_NTOKEN_MAX_EXPIRY) {
            requestedValue = ZTS_NTOKEN_MAX_EXPIRY;
        }

        return requestedValue;
    }

    Principal createPrincipalForName(String principalName, final String principalDomain, final String caller) {
        Principal principal = PrincipalUtils.createPrincipalForName(principalName, userDomain, userDomainAlias);
        if (principal == null) {
            throw requestError("Invalid principal name: " + principalName, caller, principalDomain, principalDomain);
        }
        return principal;
    }

    @Override
    public ResourceAccess getResourceAccessExt(ResourceContext ctx, String action, String resource,
            String trustDomain, String checkPrincipal, Boolean caseSensitive) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(action, TYPE_COMPOUND_NAME, principalDomain, caller);

        return getResourceAccessCheck(ctx, ((RsrcCtxWrapper) ctx).principal(), action, resource,
                trustDomain, checkPrincipal, caseSensitive == Boolean.TRUE, caller);
    }

    @Override
    public ResourceAccess getResourceAccess(ResourceContext ctx, String action, String resource,
            String trustDomain, String checkPrincipal) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(action, TYPE_COMPOUND_NAME, principalDomain, caller);
        validate(resource, TYPE_RESOURCE_NAME, principalDomain, caller);

        return getResourceAccessCheck(ctx, ((RsrcCtxWrapper) ctx).principal(), action, resource,
                trustDomain, checkPrincipal, false, caller);
    }

    ResourceAccess getResourceAccessCheck(ResourceContext ctx, Principal principal, String action, String resource,
            String trustDomain, String checkPrincipal, boolean caseSensitive, final String caller) {

        final String domainName = principal.getDomain();
        setRequestDomain(ctx, domainName);

        // if the check principal is given then we need to carry out the access
        // check against that principal

        if (checkPrincipal != null) {
            principal = createPrincipalForName(checkPrincipal.toLowerCase(), domainName, caller);
        }

        // create our response object and set the flag whether
        // or not the principal has access to the resource

        ResourceAccess access = new ResourceAccess();
        access.setGranted(authorizer.access(action, resource, principal, trustDomain, caseSensitive));

        return access;
    }

    @Override
    public Access getAccess(ResourceContext ctx, String domainName, String roleName,
            String principal) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        validate(domainName, TYPE_DOMAIN_NAME, principalDomain, caller);
        validate(roleName, TYPE_ENTITY_NAME, principalDomain, caller);
        validate(principal, TYPE_PRINCIPAL_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        domainName = domainName.toLowerCase();
        setRequestDomain(ctx, domainName);
        roleName = roleName.toLowerCase();
        principal = normalizeDomainAliasUser(principal.toLowerCase());

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("getAccess(domain: {}, principal: {}, role: {})", domainName, principal, roleName);
        }

        // first retrieve our domain data object from the cache

        DataCache data = dataStore.getDataCache(domainName);
        if (data == null) {
            setRequestDomain(ctx, ZTSConsts.ZTS_UNKNOWN_DOMAIN);
            throw notFoundError("getAccess: No such domain: " + domainName, caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // process our request and retrieve the roles for the principal

        Set<String> roles = new HashSet<>();
        dataStore.getAccessibleRoles(data, domainName, principal, null, false, roles, false);

        // create our response object and set the flag whether
        // or not the principal has access to the role

        Access access = new Access();
        access.setGranted(roles.contains(roleName));

        return access;
    }

    public CertificateAuthorityBundle getCertificateAuthorityBundle(ResourceContext ctx, String name) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), name, caller);
        validate(name, TYPE_SIMPLE_NAME, principalDomain, caller);

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case since ZMS Server
        // saves all of its object names in lower case

        name = name.toLowerCase();
        setRequestDomain(ctx, name);

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("getCertificateAuthorityBundle(name: {})", name);
        }

        // fetch the requested bundle from the cert manager

        CertificateAuthorityBundle bundle = instanceCertManager.getCertificateAuthorityBundle(name);
        if (bundle == null) {
            throw notFoundError("getCertificateAuthorityBundle: No such bundle: " + name,
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        return bundle;
    }

    @Override
    public Status getStatus(ResourceContext ctx) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        // validate our request as status request

        validateStatusRequest(ctx.request(), principalDomain, caller);

        // for now we're going to verify our certsigner connectivity
        // only if the administrator has configured it. without certsigner
        // we can still issue role tokens and temporary credentials
        // in case of failure we're going to return not found

        if (statusCertSigner) {
            if (instanceCertManager.getCACertificate(null, null) == null) {
                throw notFoundError("Unable to communicate with cert signer", caller,
                        ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
            }
        }

        // check if we're configured to check for the status file

        if (healthCheckFile != null && !healthCheckFile.exists()) {
            throw notFoundError("Error - no status available", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // if the statusChecker is set, check the status

        if (statusChecker != null) {
            try {
                statusChecker.check();
            } catch (StatusCheckException e) {
                throw error(e.getCode(), e.getMsg(), caller,
                        ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
            }
        }

        return successServerStatus;
    }

    boolean isOidcPortRequest(HttpServletRequest httpServletRequest, final String issuerOption) {

        // if the request includes a specified issuer config option
        // then we'll return our result based on that option. We'll
        // ignore any invalid values and fall back to return a result
        // based on the port number

        if (!StringUtil.isEmpty(issuerOption)) {
            if (ZTSConsts.ZTS_ISSUER_TYPE_OPENID.equals(issuerOption)) {
                return false;
            } else if (ZTSConsts.ZTS_ISSUER_TYPE_OIDC_PORT.equals(issuerOption)) {
                return true;
            }
        }

        // if our servlet request is false, then this should be an internal
        // call from our provider instances thus we're assuming it's an oidc
        // otherwise we'll handle it based on the port number

        if (httpServletRequest == null) {
            return true;
        }
        return ServletRequestUtil.getConnectorPort(httpServletRequest) == oidcPort && oidcPort != httpsPort;
    }

    @Override
    public OpenIDConfig getOpenIDConfig(ResourceContext ctx) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateOIDCRequest(ctx.request(), principalDomain, caller);

        final String hostMappedIssuer = issuerResolver.getHostMappedIssuer(ctx.request());
        if (hostMappedIssuer != null) {
            return createOpenidIDConfigObject(hostMappedIssuer);
        }

        return isOidcPortRequest(ctx.request(), null) ? oidcPortConfig : openIDConfig;
    }

    @Override
    public OAuthConfig getOAuthConfig(ResourceContext ctx) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);
        return oauthConfig;
    }

    @Override
    public Info getInfo(ResourceContext ctx) {

        final String caller = ctx.getApiName();
        final String principalDomain = logPrincipalAndGetDomain(ctx);

        validateRequest(ctx.request(), principalDomain, caller);

        if (serverInfo == null) {
            fetchInfoFromManifest(ctx.servletContext());
        }

        return serverInfo;
    }

    @Override
    public UserCertificate postUserCertificateRequest(ResourceContext ctx, UserCertificateRequest req) {

        final String caller = ctx.getApiName();

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, userDomain, userDomain);
        }

        // make sure we have a user authority configured

        if (userAuthority == null || userCertProvider == null) {
            throw requestError("User authority configuration is not set", caller, userDomain, userDomain);
        }

        // validate the request

        validate(req, TYPE_USER_CERTIFICATE_REQUEST, userDomain, caller);
        setRequestDomain(ctx, userDomain);

        // make sure we have a valid user name

        final String principalName = req.getName();
        if (!validateUserPrincipalForCert(principalName)) {
            throw requestError("User name is not valid for certificate request", caller, userDomain, userDomain);
        }
        ((RsrcCtxWrapper) ctx).logPrincipal(principalName);

        // parse our request object

        X509UserCertRequest certReq;
        try {
            certReq = new X509UserCertRequest(req.getCsr(), spiffeUriManager, certificateDataValidator);
        } catch (CryptoException ex) {
            throw requestError("Unable to parse PKCS10 CSR: " + ex.getMessage(),
                    caller, userDomain, userDomain);
        }

        // make sure the request csr matches our user name

        if (!certReq.getCommonName().equals(principalName)) {
            throw requestError("User Certificate Request mismatch: " + certReq.getCommonName() +
                    "/" + principalName, caller, userDomain, userDomain);
        }

        // validate request/csr details

        final String userName = principalName.substring(userDomainPrefix.length());
        if (!certReq.validate(userDomain, userName, validCertSubjectOrgValues)) {
            throw requestError("Unable to validate cert request", caller, userDomain, userDomain);
        }

        // get our instance provider, the method will throw an exception
        // if the provider is not found or invalid type

        InstanceProvider instanceProvider = getInstanceProvider(userCertProvider, InstanceProvider.SVIDType.X509,
            userDomain, userDomain, caller);
        
        InstanceConfirmation instance = new InstanceConfirmation()
            .setAttestationData(req.getAttestationData())
            .setDomain(userDomain).setService(userName).setProvider(userCertProvider);

        // make sure to close our provider when its no longer needed
        // and the method will do that for us

        instance = validateConfirmationData(ctx, instance, instanceProvider, userDomain, userDomain,
             ctx.request().getRemoteAddr(), caller);

        // determine the expiry time for the certificate

        final String signerKeyId = getUserX509KeySignerId(principalName, req.getX509CertSignerKeyId());
        int expiryTime = userIdentityTimeoutManager.getUserCertTimeout(principalName, signerKeyId, req.getExpiryTime());

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("User Certificate for {} expiryTime: {}", principalName, expiryTime);
        }

        Object timerX509CertMetric = metric.startTiming("certsignx509_timing", userDomain, userDomain);
        final String x509Cert = instanceCertManager.generateX509Certificate(userCertProvider, null, req.getCsr(),
                InstanceProvider.ZTS_CERT_USAGE_CLIENT, expiryTime, Priority.High, signerKeyId);
        metric.stopTiming(timerX509CertMetric, userDomain, userDomain);

        if (StringUtil.isEmpty(x509Cert)) {
            throw serverError("Unable to create certificate from the cert signer", caller, userDomain, userDomain);
        }

        final X509Certificate userCert = Crypto.loadX509Certificate(x509Cert);

        // log our certificate

        instanceCertManager.logX509Cert(null, ctx.request().getRemoteAddr(), ZTSConsts.ZTS_SERVICE, principalName, userCert);
        return new UserCertificate().setX509Certificate(x509Cert);
    }

    @Override
    public ExternalMemberCertificate postExternalMemberCertificateRequest(ResourceContext ctx,
            ExternalMemberCertificateRequest req) {

        final String caller = ctx.getApiName();

        if (readOnlyMode.get()) {
            throw requestError("Server in Maintenance Read-Only mode. Please try your request later",
                    caller, userDomain, userDomain);
        }

        if (externalMemberCertProvider == null) {
            throw requestError("External member certificate configuration is not set",
                    caller, userDomain, userDomain);
        }

        validate(req, TYPE_EXTERNAL_MEMBER_CERTIFICATE_REQUEST, userDomain, caller);
        setRequestDomain(ctx, userDomain);

        final String externalMemberName = req.getName();
        if (!validateExternalMemberPrincipalForCert(externalMemberName)) {
            throw requestError("External member name is not valid for certificate request",
                    caller, userDomain, userDomain);
        }
        ((RsrcCtxWrapper) ctx).logPrincipal(externalMemberName);

        X509ExternalMemberCertRequest certReq;
        try {
            certReq = new X509ExternalMemberCertRequest(req.getCsr(), spiffeUriManager, certificateDataValidator);
        } catch (CryptoException ex) {
            throw requestError("Unable to parse PKCS10 CSR: " + ex.getMessage(),
                    caller, userDomain, userDomain);
        }

        if (!certReq.getCommonName().equals(externalMemberName)) {
            throw requestError("External Member Certificate Request mismatch: " + certReq.getCommonName() +
                    "/" + externalMemberName, caller, userDomain, userDomain);
        }

        if (!certReq.validate(validCertSubjectOrgValues)) {
            throw requestError("Unable to validate cert request", caller, userDomain, userDomain);
        }

        InstanceProvider instanceProvider = getInstanceProvider(externalMemberCertProvider,
                InstanceProvider.SVIDType.X509, userDomain, userDomain, caller);

        InstanceConfirmation instance = new InstanceConfirmation()
                .setAttestationData(req.getAttestationData())
                .setDomain(userDomain).setService(externalMemberName)
                .setProvider(externalMemberCertProvider);

        validateConfirmationData(ctx, instance, instanceProvider, userDomain, userDomain,
                ctx.request().getRemoteAddr(), caller);

        final String signerKeyId = getExternalMemberX509KeySignerId(req.getX509CertSignerKeyId());
        int expiryTime = getExternalMemberCertTimeout(req.getExpiryTime());

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("External Member Certificate for {} expiryTime: {}", externalMemberName, expiryTime);
        }

        Object timerX509CertMetric = metric.startTiming("certsignx509_timing", userDomain, userDomain);
        final String x509Cert = instanceCertManager.generateX509Certificate(externalMemberCertProvider, null, req.getCsr(),
                InstanceProvider.ZTS_CERT_USAGE_CLIENT, expiryTime, Priority.High, signerKeyId);
        metric.stopTiming(timerX509CertMetric, userDomain, userDomain);

        if (StringUtil.isEmpty(x509Cert)) {
            throw serverError("Unable to create certificate from the cert signer", caller, userDomain, userDomain);
        }

        final X509Certificate externalMemberCert = Crypto.loadX509Certificate(x509Cert);
        instanceCertManager.logX509Cert(null, ctx.request().getRemoteAddr(), ZTSConsts.ZTS_SERVICE,
                externalMemberName, externalMemberCert);
        return new ExternalMemberCertificate().setX509Certificate(x509Cert);
    }

    boolean validateUserPrincipalForCert(final String principalName) {
        if (StringUtil.isEmpty(principalName)) {
            LOGGER.error("User name for certificate request is empty");
            return false;
        }
        // the principal name cannot include wild cards
        if (principalName.contains("*")) {
            LOGGER.error("User name for certificate request cannot include wild cards");
            return false;
        }
        // it must start with the user domain prefix
        if (!principalName.startsWith(userDomainPrefix)) {
            LOGGER.error("User name {} for certificate request must start with the user domain prefix", principalName);
            return false;
        }
        if (userAuthority.getUserType(principalName) != Authority.UserType.USER_ACTIVE) {
            LOGGER.error("User {} is not valid", principalName);
            return false;
        }
        return true;
    }

    boolean validateExternalMemberPrincipalForCert(final String principalName) {
        if (StringUtil.isEmpty(principalName)) {
            LOGGER.error("External member name for certificate request is empty");
            return false;
        }
        if (principalName.contains("*")) {
            LOGGER.error("External member name for certificate request cannot include wild cards");
            return false;
        }
        try {
            validate(principalName, TYPE_EXTERNAL_MEMBER_NAME, userDomain, "validateExternalMemberPrincipalForCert");
        } catch (ResourceException ex) {
            LOGGER.error("External member name validation failed for principal {} in domain {}: {}",
                    principalName, userDomain, ex.getMessage());
            return false;
        }
        if (!isExternalMemberCertDomainAllowed(principalName)) {
            LOGGER.error("External member domain is not allowed for certificate request: {}", principalName);
            return false;
        }
        return true;
    }

    boolean isExternalMemberCertDomainAllowed(final String principalName) {
        final int idx = principalName == null ? -1 : principalName.indexOf(AuthorityConsts.ATHENZ_PRINCIPAL_ENTITY_CHAR);
        if (idx <= 0) {
            return false;
        }
        return externalMemberCertAllowedDomains.contains(principalName.substring(0, idx).toLowerCase(Locale.ROOT));
    }

    String getUserX509KeySignerId(final String principalName, final String requestSignerKeyId) {
        final String authoritySignerKeyId = userAuthority.getSignerKeyId(principalName, requestSignerKeyId);
        if (!StringUtil.isEmpty(authoritySignerKeyId)) {
            return authoritySignerKeyId;
        }
        if (StringUtil.isEmpty(requestSignerKeyId)) {
            return null;
        }
        if (!validUserX509CertSignerKeyIds.contains(requestSignerKeyId)) {
            LOGGER.error("Request signer key id {} is not in the allowed list", requestSignerKeyId);
            return null;
        }
        return requestSignerKeyId;
    }

    String getExternalMemberX509KeySignerId(final String requestSignerKeyId) {
        if (StringUtil.isEmpty(requestSignerKeyId)) {
            return null;
        }
        if (!validExternalMemberX509CertSignerKeyIds.contains(requestSignerKeyId)) {
            LOGGER.error("Request signer key id {} is not in the allowed list", requestSignerKeyId);
            return null;
        }
        return requestSignerKeyId;
    }

    int getExternalMemberCertTimeout(final Integer requestedExpiryTime) {
        int expiryTime = externalMemberCertDefaultTimeout;
        if (requestedExpiryTime != null && requestedExpiryTime > 0 && requestedExpiryTime < expiryTime) {
            expiryTime = requestedExpiryTime;
        }
        return Math.min(expiryTime, externalMemberCertMaxTimeout);
    }

    synchronized void fetchInfoFromManifest(ServletContext servletContext) {

        if (serverInfo != null) {
            return;
        }
        Info info = new Info();
        Properties prop = new Properties();
        try {
            prop.load(servletContext.getResourceAsStream("/META-INF/MANIFEST.MF"));
            info.setBuildJdkSpec(prop.getProperty("Build-Jdk-Spec"));
            info.setImplementationTitle(prop.getProperty("Implementation-Title"));
            info.setImplementationVendor(prop.getProperty("Implementation-Vendor"));
            info.setImplementationVersion(prop.getProperty("Implementation-Version"));
        } catch (Exception ex) {
            LOGGER.error("Unable to read war /META-INF/MANIFEST.MF", ex);
        }
        serverInfo = info;
    }

    @Override
    public Schema getRdlSchema(ResourceContext context) {
        return schema;
    }

    void validateRequest(HttpServletRequest request, final String principalDomain, final String caller) {
        validateRequest(request, principalDomain, caller, false, false);
    }

    void validateOIDCRequest(HttpServletRequest request, final String principalDomain, final String caller) {
        validateRequest(request, principalDomain, caller, false, true);
    }

    void validateStatusRequest(HttpServletRequest request, final String principalDomain, final String caller) {
        validateRequest(request, principalDomain, caller, true, false);
    }

    void validateRequest(HttpServletRequest request, final String principalDomain, final String caller,
                         boolean statusRequest, boolean oidcRequest) {

        // first validate if we're required process this over TLS only

        if (secureRequestsOnly && !request.isSecure()) {
            throw requestError(caller + "request must be over TLS", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // second check if this is a status port, so we can only
        // process on status requests

        if (statusPort > 0 && statusPort != httpPort && statusPort != httpsPort) {

            // non status requests must not take place on the status port

            if (!statusRequest && ServletRequestUtil.getConnectorPort(request) == statusPort) {
                throw requestError("incorrect port number for a non-status request",
                        caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
            }

            // status requests must not take place on a non-status port

            if (statusRequest && ServletRequestUtil.getConnectorPort(request) != statusPort) {
                throw requestError("incorrect port number for a status request",
                        caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
            }
        }

        // final check is for oidc requests

        if (oidcPort > 0 && oidcPort != httpsPort) {

            // non oidc requests must not take place on the oidc port

            if (!oidcRequest && ServletRequestUtil.getConnectorPort(request) == oidcPort) {
                throw requestError("incorrect port number for a non-oidc request",
                        caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
            }
        }
    }

    void validate(Object val, final String type, final String principalDomain, final String caller) {
        if (val == null) {
            throw requestError(caller + ": Missing or malformed " + type, caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }

        // the validator is not expected to throw, but if it does, we'll
        // report it as a regular validation failure without the stack trace.
        // we're catching Throwable since a very long value may cause the
        // underlying regex matcher to throw a StackOverflowError (an Error,
        // not an Exception) due to the recursive name patterns

        boolean valid;
        String error;
        try {
            Result result = validator.validate(val, type);
            valid = result.valid;
            error = result.error;
        } catch (Throwable ex) {
            valid = false;
            error = ex.getMessage();
        }
        if (!valid) {
            throw requestError(ZTSUtils.validationErrorMessage(caller, val, type, error), caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }
    }

    /**
     * The audience value for access tokens issued through the jag endpoints and
     * id tokens issued through the instance register (jwt svid) endpoint is
     * caller specified and free form (e.g. a uri). However, the server itself generates
     * audience values in the form of client-id:role-name (role_in_aud_claim) so
     * relying parties can enforce a per-role gate. To make sure a caller cannot
     * mint a token asserting membership in a role/group it does not have, we
     * reject any caller supplied audience that is in the form of an athenz
     * role/group reference: domain:role.name, domain:group.name, client-id:role
     * or client-id:domain:role.name. Values such as URIs are still accepted.
     * @param audience caller specified audience value
     * @param principalDomain principal domain for metric reporting
     * @param caller api name for error reporting
     */
    void validateTokenAudienceNotRoleOrGroup(final String audience, final String principalDomain,
            final String caller) {
        if (StringUtil.isEmpty(audience)) {
            return;
        }
        // whitespace and control characters are never valid in an audience
        // value and would allow a role/group reference with trailing or
        // embedded whitespace to bypass the check below while still being
        // matched by a relying party that trims the claim value before comparing
        if (containsWhitespaceOrControlChars(audience)) {
            throw requestError("Audience must not contain whitespace or control characters",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }
        if (isRoleOrGroupAudience(audience)) {
            throw requestError("Audience must not be in the form of a role or group reference",
                    caller, ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }
    }

    static boolean containsWhitespaceOrControlChars(final String value) {
        for (int i = 0; i < value.length(); i++) {
            final char ch = value.charAt(i);
            if (Character.isWhitespace(ch) || Character.isSpaceChar(ch) || Character.isISOControl(ch)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check if the given audience value looks like an athenz role/group
     * reference as generated by the server when role_in_aud_claim is
     * requested: domain:role-name, client-id:role-name, domain:role.name,
     * domain:group.name, client-id:domain:role.name or client-id:domain:group.name.
     * The components are athenz compound names (same character set as the
     * DomainName/ServiceName/EntityName types in the rdl) separated by colons.
     * URIs and URNs with more components (e.g. urn:ietf:params:oauth) are
     * not matched since the server never generates such values. The check
     * is implemented as a linear scan rather than a regular expression since
     * the value is caller controlled and unbounded in length, and java's regex
     * engine recurses on repeated groups which can exhaust the stack.
     * @param audience caller specified audience value
     * @return true if the value is in the form of a role/group reference
     */
    static boolean isRoleOrGroupAudience(final String audience) {
        if (StringUtil.isEmpty(audience)) {
            return false;
        }
        final int firstColon = audience.indexOf(':');
        if (firstColon == -1) {
            return false;
        }
        if (!isCompoundName(audience, 0, firstColon)) {
            return false;
        }
        final int secondColon = audience.indexOf(':', firstColon + 1);
        if (secondColon == -1) {
            // domain:role-name, client-id:role-name, domain:role.name or domain:group.name
            return isCompoundName(audience, firstColon + 1, audience.length());
        }
        // client-id:domain:role.name or client-id:domain:group.name
        if (!isCompoundName(audience, firstColon + 1, secondColon)) {
            return false;
        }
        final int nameStart;
        if (audience.startsWith(AuthorityConsts.ROLE_SEP, secondColon)) {
            nameStart = secondColon + AuthorityConsts.ROLE_SEP.length();
        } else if (audience.startsWith(AuthorityConsts.GROUP_SEP, secondColon)) {
            nameStart = secondColon + AuthorityConsts.GROUP_SEP.length();
        } else {
            return false;
        }
        return isCompoundName(audience, nameStart, audience.length());
    }

    /**
     * Check if the given range of the value is an athenz compound name:
     * one or more simple names ([a-zA-Z0-9_][a-zA-Z0-9_-]*) separated by dots
     * @param value string to check
     * @param from start index (inclusive)
     * @param to end index (exclusive)
     * @return true if the range is a valid compound name
     */
    static boolean isCompoundName(final String value, int from, int to) {
        if (from >= to) {
            return false;
        }
        boolean componentStart = true;
        for (int i = from; i < to; i++) {
            final char ch = value.charAt(i);
            if (ch == '.') {
                if (componentStart) {
                    return false;
                }
                componentStart = true;
            } else if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_') {
                componentStart = false;
            } else if (ch == '-') {
                if (componentStart) {
                    return false;
                }
            } else {
                return false;
            }
        }
        return !componentStart;
    }

    void validatePrincipalNotRoleIdentity(Principal principal, final String caller) {
        if (principal != null && principal.getRoles() != null) {
            throw forbiddenError("Role Identity not authorized for request", caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principal.getDomain());
        }
    }

    void validateIpAddress(final String ip, final String caller, final String requestDomain, final String principalDomain) {
        if (ip != null && !InetAddressUtils.isIPv4Address(ip) && !InetAddressUtils.isIPv6Address(ip)) {
            throw requestError("Invalid IP address", caller, requestDomain, principalDomain);
        }
    }

    String validateCertSignerKeyId(final String signerKeyId) {

        // if we don't have a configured list in the server then
        // we'll just return the requested key id as is

        if (validServiceX509CertSignerKeyIds.isEmpty()) {
            return signerKeyId;
        }

        // if the key id is empty then nothing to check

        if (StringUtil.isEmpty(signerKeyId)) {
            return null;
        }

        // if the key id is not allowed, then return null

        if (validServiceX509CertSignerKeyIds.contains(signerKeyId)) {
            return signerKeyId;
        }

        LOGGER.error("Unknown signer key id: '{}' in the certificate request", signerKeyId);
        return null;
    }

    String logPrincipalAndGetDomain(ResourceContext ctx) {

        // we are going to log our principal and validate that it
        // contains expected data

        final String principalName = ((RsrcCtxWrapper) ctx).logPrincipal();
        final String principalDomain = ((RsrcCtxWrapper) ctx).getPrincipalDomain();
        if (principalName != null) {
            validate(principalName, TYPE_PRINCIPAL_NAME, "logPrincipal", principalDomain);
        }
        return principalDomain;
    }

    String getPrincipalDomain(ResourceContext ctx) {
        if (ctx == null) {
            return null;
        }
        final Principal ctxPrincipal = ((RsrcCtxWrapper) ctx).principal();
        return ctxPrincipal == null ? null : ctxPrincipal.getDomain();
    }

    void setRequestDomain(ResourceContext ctx, String requestDomainName) {
        ((RsrcCtxWrapper) ctx).setRequestDomain(requestDomainName);
    }

    String getRequestDomainName(ResourceContext ctx) {
        if (ctx == null) {
            return null;
        }
        return ((RsrcCtxWrapper) ctx).getRequestDomain();
    }

    Object getTimerMetric(ResourceContext ctx) {
        if (ctx == null) {
            return null;
        }
        return ((RsrcCtxWrapper) ctx).getTimerMetric();
    }

    protected RuntimeException error(int code, final String msg, final String caller,
                                     final String requestDomain, final String principalDomain) {

        LOGGER.error("Error: {} request-domain: {} principal-domain: {} code: {} message: {}",
                caller, requestDomain, principalDomain, code, msg);

        // emit our metrics if configured. the method will automatically
        // return from the caller if caller is null

        ZTSUtils.emitMonmetricError(code, caller, requestDomain, principalDomain, this.metric);
        return new ResourceException(code, new ResourceError().code(code).message(msg));
    }

    protected RuntimeException authError(final String msg, final String caller, final String requestDomain,
                                            final String principalDomain) {
        return error(ResourceException.UNAUTHORIZED, msg, caller, requestDomain, principalDomain);
    }

    protected RuntimeException requestError(final String msg, final String caller, final String requestDomain,
                                            final String principalDomain) {
        return error(ResourceException.BAD_REQUEST, msg, caller, requestDomain, principalDomain);
    }

    protected RuntimeException forbiddenError(final String msg, final String caller, final String requestDomain,
                                              final String principalDomain) {
        return error(ResourceException.FORBIDDEN, msg, caller, requestDomain, principalDomain);
    }

    protected RuntimeException notFoundError(final String msg, final String caller, final String requestDomain,
                                             final String principalDomain) {
        return error(ResourceException.NOT_FOUND, msg, caller, requestDomain, principalDomain);
    }

    protected RuntimeException serverError(final String msg, final String caller, final String requestDomain,
                                           final String principalDomain) {
        return error(ResourceException.INTERNAL_SERVER_ERROR, msg, caller, requestDomain, principalDomain);
    }

    public ResourceContext newResourceContext(ServletContext servletContext, HttpServletRequest request,
            HttpServletResponse response, String apiName) {

        Object timerMetric = metric.startTiming(ztsMetricLatencyName, null, null, request.getMethod(),
                apiName.toLowerCase());

        // check to see if we want to allow this URI to be available
        // with optional authentication support

        boolean optionalAuth = StringUtils.requestUriMatch(request.getRequestURI(),
                authFreeUriSet, authFreeUriList);
        Authority reqUserAuthority = validateUserAuthorityPrincipals.get() ? userAuthority : null;
        return new RsrcCtxWrapper(servletContext, request, response, authorities, optionalAuth, authorizer,
                metric, timerMetric, apiName, reqUserAuthority, userDomain);
    }

    String getExceptionMsg(String prefix, ResourceContext ctx, Exception ex, String hostname) {
        return prefix + ex.getMessage() +
                " client: " + ctx.request().getHeader(USER_AGENT_HDR) +
                " clientIP: " + ctx.request().getRemoteAddr() +
                " clientHost: " + hostname;
    }

    Authority getAuthority(String className) {

        LOGGER.debug("Loading authority {}...", className);

        Authority authority;
        try {
            authority = (Authority) Class.forName(className).getDeclaredConstructor().newInstance();
        } catch (Exception ex) {
            LOGGER.error("Invalid Authority class: {}", className, ex);
            return null;
        }
        return authority;
    }

    public static String getRootDir() {

        if (ROOT_DIR == null) {
            ROOT_DIR = System.getProperty(ZTSConsts.ZTS_PROP_ROOT_DIR, ZTSConsts.ATHENZ_ROOT_DIR);
        }

        return ROOT_DIR;
    }

    String normalizeDomainAliasUser(String user) {
        if (user != null && userDomainAliasPrefix != null && user.startsWith(userDomainAliasPrefix)) {
            if (user.indexOf('.', userDomainAliasPrefix.length()) == -1) {
                return userDomainPrefix + user.substring(userDomainAliasPrefix.length());
            }
        }
        return user;
    }

    boolean isPrincipalRoleCertificateAccessValid(Principal principal, String domainName, Set<String> roles) {

        // if the principal has no roles or an empty set then
        // we have nothing to check

        final List<String> princRoles = principal.getRoles();
        if (princRoles == null || princRoles.isEmpty()) {
            return true;
        }

        // verify that every role we're returning in the response
        // matches to a role from the principal object. the role
        // list from the principal object (typically from a role
        // certificate) expected to have full role resource names.

        for (String role : roles) {
            final String roleName = domainName + AuthorityConsts.ROLE_SEP + role;
            if (!princRoles.contains(roleName)) {
                LOGGER.error("Principal Role list does not include '{}'", roleName);
                return false;
            }
        }
        return true;
    }

    public void recordMetrics(ResourceContext ctx, int httpStatus) {
        final String principalDomainName = getPrincipalDomain(ctx);
        final String domainName = getRequestDomainName(ctx);
        final Object timerMetric = getTimerMetric(ctx);
        final String httpMethod = (ctx != null) ? ctx.getHttpMethod() : null;
        final String apiName = (ctx != null) ? ctx.getApiName() : null;
        final String timerName = (apiName != null) ? apiName + "_timing" : null;
        metric.increment(ztsMetricCounterName, domainName, principalDomainName, httpMethod, httpStatus, apiName);
        metric.stopTiming(timerMetric, domainName, principalDomainName, httpMethod, httpStatus, timerName);
    }

    @Override
    public void publishChangeMessage(ResourceContext ctx, int httpStatus) {
        // do nothing..
    }

    private void disallowAuthorizedServicePrincipal(final String authorizedService, final String actionDescription,
            final String caller, final String principalDomain) {
        if (!StringUtil.isEmpty(authorizedService)) {
            LOGGER.error("The authorized service principal {} cannot be used for {}",
                    authorizedService, actionDescription);
            throw forbiddenError("Authorized service principal forbidden for " + actionDescription, caller,
                    ZTSConsts.ZTS_UNKNOWN_DOMAIN, principalDomain);
        }
    }
}
