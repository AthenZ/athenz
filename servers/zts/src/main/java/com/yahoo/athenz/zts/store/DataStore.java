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
package com.yahoo.athenz.zts.store;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import com.yahoo.athenz.auth.AuthorityConsts;
import com.yahoo.athenz.auth.KeyStore;
import com.yahoo.athenz.auth.ServerPrivateKey;
import com.yahoo.athenz.auth.util.StringUtils;
import com.yahoo.athenz.common.ServerCommonConsts;
import com.yahoo.athenz.common.metrics.Metric;
import com.yahoo.athenz.common.server.db.RolesProvider;
import com.yahoo.athenz.common.server.key.PubKeysProvider;
import com.yahoo.athenz.common.server.store.ChangeLogStore;
import com.yahoo.athenz.common.server.util.ConfigProperties;
import com.yahoo.athenz.common.server.util.AuthzHelper;
import com.yahoo.athenz.common.server.util.ResourceUtils;
import com.yahoo.athenz.common.utils.SignUtils;
import com.yahoo.athenz.zms.*;
import com.yahoo.athenz.zms.PublicKeyEntry;
import com.yahoo.athenz.zms.ServiceIdentity;
import com.yahoo.athenz.zts.*;
import com.yahoo.rdl.*;
import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.common.config.AthenzConfig;
import com.yahoo.athenz.zts.bundle.SignatureHasher;
import com.yahoo.athenz.zts.cache.DataCache;
import com.yahoo.athenz.zts.cache.DataCacheProvider;
import com.yahoo.athenz.zts.cache.MemberRole;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECPoint;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.jcajce.provider.asymmetric.util.EC5Util;
import org.eclipse.jetty.util.StringUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.SecretKey;

import static com.yahoo.athenz.common.ServerCommonConsts.ATHENZ_SYS_DOMAIN;
import static com.yahoo.athenz.common.ServerCommonConsts.PROP_ATHENZ_CONF;
import static com.yahoo.athenz.zts.ZTSConsts.ZTS_ISSUE_ROLE_CERT_TAG;

public class DataStore implements DataCacheProvider, RolesProvider, PubKeysProvider, KeyStore {

    ChangeLogStore changeLogStore;
    private CloudStore cloudStore;
    protected final Metric metric;
    private final Cache<String, DataCache> cacheStore;
    final Cache<String, PublicKey> zmsPublicKeyCache;
    final Cache<String, PublicKey> svcPublicKeyCache;
    final Cache<String, String> svcCredsCache;
    final Cache<String, List<GroupMember>> groupMemberCache;
    final Cache<String, List<GroupMember>> principalGroupCache;
    final RequireRoleCertCache requireRoleCertCache;
    final Map<String, List<String>> hostCache;
    final Map<String, String> publicKeyCache;
    final JWKList zmsJWKList;
    final JWKList zmsJWKListStrictRFC;
    volatile JWKList ztsJWKList;
    volatile JWKList ztsJWKListStrictRFC;
    final boolean ztsJwkFromSysAuth;
    private List<PublicKeyEntry> ztsSigningPublicKeys = Collections.emptyList();
    volatile long ztsJwkVersion = 0;
    private Map<String, String> ztsSysAuthPublicKeys = Collections.emptyMap();
    private final Object ztsJwkMutex = new Object();
    private final ObjectMapper jsonMapper;
    private final Base64.Decoder base64Decoder;
    protected SecretKey serviceCredsEncryptionKey = null;
    protected String serviceCredsEncryptionAlgorithm = null;

    long updDomainRefreshTime;
    long delDomainRefreshTime;
    long checkDomainRefreshTime;
    long lastDeleteRunTime;
    long lastCheckRunTime;
    long domainFetchRefreshTime;
    int domainFetchCount;
    boolean jwsDomainSupport;

    private static final String ROLE_POSTFIX = ":role.";

    private final ReentrantReadWriteLock hostRWLock = new ReentrantReadWriteLock();
    private final Lock hostRLock = hostRWLock.readLock();
    private final Lock hostWLock = hostRWLock.writeLock();

    private final ReentrantReadWriteLock pkeyRWLock = new ReentrantReadWriteLock();
    private final Lock pkeyRLock = pkeyRWLock.readLock();
    private final Lock pkeyWLock = pkeyRWLock.writeLock();

    private static final String ZTS_PROP_DOMAIN_UPDATE_TIMEOUT = "athenz.zts.zms_domain_update_timeout";
    private static final String ZTS_PROP_DOMAIN_DELETE_TIMEOUT = "athenz.zts.zms_domain_delete_timeout";
    private static final String ZTS_PROP_DOMAIN_CHECK_TIMEOUT  = "athenz.zts.zms_domain_check_timeout";
    private static final String ZTS_PROP_DOMAIN_JWS_SUPPORT    = "athenz.zts.zms_domain_jws_support";
    private static final String ZTS_PROP_DOMAIN_FETCH_TIMEOUT  = "athenz.zts.zms_domain_fetch_timeout";
    private static final String ZTS_PROP_DOMAIN_FETCH_COUNT    = "athenz.zts.zms_domain_fetch_count";

    private static final String ZTS_SYS_AUTH_SERVICE = ATHENZ_SYS_DOMAIN + "." + ServerCommonConsts.ZTS_SERVICE;
    private static final String METRIC_JWK_REBUILD_REJECTED = "zts_jwk_rebuild_rejected";
    private static final String METRIC_JWK_SIGNING_KEY_MISMATCH = "zts_jwk_signing_key_mismatch";

    private static final Logger LOGGER = LoggerFactory.getLogger(DataStore.class);

    private record JwkLists(List<JWK> keys, List<JWK> keysStrictRFC) {
        boolean isEmpty() {
            return keys.isEmpty() || keysStrictRFC.isEmpty();
        }
    }

    public DataStore(ChangeLogStore clogStore, CloudStore cloudStore, Metric metric) {

        // save our store objects

        this.changeLogStore = clogStore;
        this.setCloudStore(cloudStore);
        this.metric = metric;

        // generate our cache stores

        cacheStore = CacheBuilder.newBuilder().concurrencyLevel(25).build();
        zmsPublicKeyCache = CacheBuilder.newBuilder().concurrencyLevel(25).build();

        groupMemberCache = CacheBuilder.newBuilder().concurrencyLevel(25).build();
        principalGroupCache = CacheBuilder.newBuilder().concurrencyLevel(25).build();

        requireRoleCertCache = new RequireRoleCertCache();

        zmsJWKList = new JWKList();
        zmsJWKListStrictRFC = new JWKList();
        ztsJWKList = new JWKList();
        ztsJWKListStrictRFC = new JWKList();

        hostCache = new HashMap<>();
        publicKeyCache = new HashMap<>();
        svcPublicKeyCache = CacheBuilder.newBuilder().concurrencyLevel(25).build();
        svcCredsCache = CacheBuilder.newBuilder().concurrencyLevel(25).build();

        // our configured values are going to be in seconds, so we need
        // to convert our input in seconds to milliseconds

        updDomainRefreshTime = ConfigProperties.retrieveConfigSetting(ZTS_PROP_DOMAIN_UPDATE_TIMEOUT, 60);
        delDomainRefreshTime = ConfigProperties.retrieveConfigSetting(ZTS_PROP_DOMAIN_DELETE_TIMEOUT, 3600);
        checkDomainRefreshTime = ConfigProperties.retrieveConfigSetting(ZTS_PROP_DOMAIN_CHECK_TIMEOUT, 600);

        // we will not let our domain delete/check update time be shorter
        // than the domain update time so if that's the case we'll
        // set both to be the same value

        if (delDomainRefreshTime < updDomainRefreshTime) {
            delDomainRefreshTime = updDomainRefreshTime;
        }

        if (checkDomainRefreshTime < updDomainRefreshTime) {
            checkDomainRefreshTime = updDomainRefreshTime;
        }

        lastDeleteRunTime = System.currentTimeMillis();
        lastCheckRunTime = System.currentTimeMillis();

        // configure how fresh our domain files must be. if the last fetch
        // time is before configured number of seconds, we'll fetch a new
        // version of the domain data from ZMS. We also have a limit on how
        // many domains to update during each run

        domainFetchRefreshTime = ConfigProperties.retrieveConfigSetting(ZTS_PROP_DOMAIN_FETCH_TIMEOUT, 2592000);
        domainFetchCount = ConfigProperties.retrieveConfigSetting(ZTS_PROP_DOMAIN_FETCH_COUNT, 10);

        // determine where we publish our own zts public keys from: the static
        // athenz.conf file (default) or the sys.auth.zts service identity

        ztsJwkFromSysAuth = isZtsJwkFromSysAuth(System.getProperty(ZTSConsts.ZTS_PROP_JWK_SOURCE,
                ZTSConsts.ZTS_JWK_SOURCE_ATHENZ_CONF).trim());

        /* load the zms public key from configuration files */

        if (!loadAthenzPublicKeys()) {
            throw new IllegalArgumentException("Unable to initialize public keys");
        }

        // check if we're configured to enable jws domain support
        // instead of signed domains and update changelog store

        jwsDomainSupport = Boolean.parseBoolean(System.getProperty(ZTS_PROP_DOMAIN_JWS_SUPPORT, "false"));
        clogStore.setJWSDomainSupport(jwsDomainSupport);

        // initialize our jackson object mapper

        jsonMapper = new ObjectMapper();
        jsonMapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

        base64Decoder = Base64.getUrlDecoder();
    }

    boolean processLocalSignedDomain(String domainName) {

        boolean result = false;
        try {
            result = processSignedDomain(changeLogStore.getLocalSignedDomain(domainName), false);
        } catch (Exception ex) {
             LOGGER.error("Unable to process local domain {}", domainName, ex);
        }

        if (!result) {
            LOGGER.error("Invalid local domain: {}. Refresh from ZMS required", domainName);
        }

        return result;
    }

    boolean validateSignedDomain(SignedDomain signedDomain) {

        DomainData domainData = signedDomain.getDomain();
        String keyId = signedDomain.getKeyId();
        String signature = signedDomain.getSignature();

        PublicKey zmsKey = zmsPublicKeyCache.getIfPresent(keyId == null ? "0" : keyId);
        if (zmsKey == null) {
            metric.increment("domain_validation_failure", domainData.getName());
            LOGGER.error("validateSignedDomain: ZMS Public Key id={} not available", keyId);
            return false;
        }

        boolean result = false;
        try {
            result = Crypto.verify(SignUtils.asCanonicalString(domainData), zmsKey, signature);
        } catch (Exception ex) {
            LOGGER.error("validateSignedDomain: Domain={} signature validation exception",
                    domainData.getName(), ex);
        }

        if (!result) {
            metric.increment("domain_validation_failure", domainData.getName());
            LOGGER.error("validateSignedDomain: Domain={} signature validation failed", domainData.getName());
            LOGGER.error("validateSignedDomain: Signed Domain Data: {}", SignUtils.asCanonicalString(domainData));
        }

        return result;
    }

    public boolean processSignedDomain(SignedDomain signedDomain, boolean saveInStore) {

        DomainData domainData = signedDomain.getDomain();
        final String domainName = domainData.getName();

        LOGGER.info("Processing domain: {}", domainName);

        try {
            // before doing anything else let's validate our domain

            if (!validateSignedDomain(signedDomain)) {
                return false;
            }

            // if the domain is disabled we're going to skip
            // processing this domain. however, we must invalidate
            // our cache and save the updated data with disabled
            // flag before assuming success

            if (domainData.getEnabled() == Boolean.FALSE) {
                LOGGER.info("Skipping disabled domain: {}", domainName);
                deleteDomainFromCache(domainName);
                if (saveInStore) {
                    changeLogStore.saveLocalDomain(domainName, signedDomain);
                }
                return true;
            }

            processDomainData(domainData, false);

            if (saveInStore) {
                changeLogStore.saveLocalDomain(domainName, signedDomain);
            }

            return true;

        } catch (Exception ex) {
            LOGGER.error("unable to process signed domain: {}", domainName, ex);
            return false;
        }
    }

    public void processSignedDomainChecks() {

        // retrieve the list of domains from ZMS

        SignedDomains signedDomains = changeLogStore.getServerDomainModifiedList();
        if (signedDomains == null) {
            return;
        }

        // go through each domain in the list. if it doesn't exist
        // in the local list we need to update it. if it exists
        // but with an older last modified time, then we need
        // to update it unless the domain is disabled

        for (SignedDomain zmsDomain : signedDomains.getDomains()) {

            final DomainData domainData = zmsDomain.getDomain();
            if (processDomainCheck(getDomainData(domainData.getName()), domainData)) {

                SignedDomain signedDomain = changeLogStore.getServerSignedDomain(domainData.getName());

                if (signedDomain == null) {
                    continue;
                }

                processSignedDomain(signedDomain, true);
            }
        }

        // get the list of all local domains that need to be refreshed
        // based on their last fetch time and process them

        List<String> refreshDomainList = getDomainRefreshList();
        LOGGER.info("refreshing {} domain(s)...", refreshDomainList.size());

        for (String domainName : refreshDomainList) {
            SignedDomain signedDomain = changeLogStore.getServerSignedDomain(domainName);
            if (signedDomain == null) {
                continue;
            }
            processSignedDomain(signedDomain, true);
        }
    }

    List<String> getDomainRefreshList() {

        Map<String, DomainAttributes> domainMap = changeLogStore.getLocalDomainAttributeList();
        if (domainMap == null) {
            return Collections.emptyList();
        }

        int fetchCount = 0;
        List<String> domainRefreshList = new ArrayList<>();
        long now = System.currentTimeMillis() / 1000;
        for (Map.Entry<String, DomainAttributes> entry : domainMap.entrySet()) {
            if (now - entry.getValue().getFetchTime() > domainFetchRefreshTime) {
                domainRefreshList.add(entry.getKey());
                fetchCount++;
            }

            // if we have reached our limit, we need to break out of the loop
            // and process the rest of the domains later.

            if (fetchCount >= domainFetchCount) {
                break;
            }
        }

        return domainRefreshList;
    }

    // Internal
    boolean processSignedDomains(SignedDomains signedDomains) {

        /* if we have received no data from ZMS server then we're not
         * going to update our last modification time and instead we'll
         * just continue using the old one until we get some updates
         * from ZMS Server */

        if (signedDomains == null) {
            LOGGER.info("No updates received from ZMS Server");
            return true;
        }

        /* now process all of our domains */

        List<SignedDomain> domains = signedDomains.getDomains();
        if (domains == null || domains.isEmpty()) {
            LOGGER.info("No updates received from ZMS Server");
            return true;
        }

        // we're going to return success as long as one of the
        // domains was successfully processed, otherwise there is
        // no point of retrying all domains over and over again

        boolean result = false;
        for (SignedDomain domain : domains) {
            if (processSignedDomain(domain, true)) {
                result = true;
            }
        }

        return result;
    }

    /**
     * Poll for new domains and updated domains from the ChangeLogStore (ZMS).
     * Called by {@code DataUpdater.run()} thread. Deletes are handled separately in {@code processDomainDeletes()}
     * @return true if we have updates, false otherwise
     */
    public boolean processSignedDomainUpdates() {

        StringBuilder lastModTimestamp = new StringBuilder(128);
        SignedDomains signedDomains = changeLogStore.getUpdatedSignedDomains(lastModTimestamp);

        /* if our data back was null and the last mod timestamp
         * is also empty then we had a failure */

        if (signedDomains == null && lastModTimestamp.length() == 0) {
            return false;
        }

        /* process all of our received updated domains */

        boolean result = processSignedDomains(signedDomains);
        if (result) {
            changeLogStore.setLastModificationTimestamp(lastModTimestamp.toString());
        }

        return result;
    }

    boolean processLocalJWSDomain(String domainName) {

        boolean result = false;
        try {
            result = processJWSDomain(changeLogStore.getLocalJWSDomain(domainName), false);
        } catch (Exception ex) {
            LOGGER.error("Unable to process local domain {}", domainName, ex);
        }

        if (!result) {
            LOGGER.error("Invalid local domain: {}. Refresh from ZMS required", domainName);
        }

        return result;
    }

    boolean validateJWSDomain(final String domainName, JWSDomain jwsDomain) {

        Function<String, PublicKey> keyGetter = zmsPublicKeyCache::getIfPresent;
        boolean result = Crypto.validateJWSDocument(jwsDomain.getProtectedHeader(), jwsDomain.getPayload(),
                jwsDomain.getSignature(), keyGetter);

        if (!result) {
            metric.increment("domain_validation_failure", domainName);
            LOGGER.error("validateJWSDomain: Domain={} signature validation failed", domainName);
        }

        return result;
    }

    public boolean processJWSDomain(JWSDomain jwsDomain, boolean saveInStore) {

        DomainData domainData;
        try {
            byte[] payload = base64Decoder.decode(jwsDomain.getPayload());
            domainData = jsonMapper.readValue(payload, DomainData.class);
        } catch (Exception ex) {
            LOGGER.error("Unable to parse jws domain", ex);
            return false;
        }

        final String domainName = domainData.getName();
        LOGGER.info("Processing domain: {}", domainName);

        try {
            // before doing anything else let's validate our domain

            if (!validateJWSDomain(domainName, jwsDomain)) {
                return false;
            }

            // if the domain is disabled we're going to skip
            // processing this domain. however, we must invalidate
            // our cache and save the updated data with disabled
            // flag before assuming success

            if (domainData.getEnabled() == Boolean.FALSE) {
                LOGGER.info("Skipping disabled domain: {}", domainName);
                deleteDomainFromCache(domainName);
                if (saveInStore) {
                    changeLogStore.saveLocalDomain(domainName, jwsDomain);
                }
                return true;
            }

            processDomainData(domainData, true);

            if (saveInStore) {
                changeLogStore.saveLocalDomain(domainName, jwsDomain);
            }

            return true;

        } catch (Exception ex) {
            LOGGER.error("unable to process jws domain: {}", domainName, ex);
            return false;
        }
    }

    public void processJWSDomainChecks() {

        // retrieve the list of domains from ZMS

        SignedDomains signedDomains = changeLogStore.getServerDomainModifiedList();
        if (signedDomains == null) {
            return;
        }

        // go through each domain in the list. if it doesn't exist
        // in the local list we need to update it. if it exists
        // but with an older last modified time, then we need
        // to update it unless the domain is disabled

        for (SignedDomain zmsDomain : signedDomains.getDomains()) {

            final DomainData domainData = zmsDomain.getDomain();
            if (processDomainCheck(getDomainData(domainData.getName()), domainData)) {

                JWSDomain jwsDomain = changeLogStore.getServerJWSDomain(domainData.getName());
                if (jwsDomain == null) {
                    continue;
                }

                processJWSDomain(jwsDomain, true);
            }
        }

        // get the list of all local domains that need to be refreshed
        // based on their last fetch time and process them

        List<String> refreshDomainList = getDomainRefreshList();
        LOGGER.info("refreshing {} domain(s)...", refreshDomainList.size());

        for (String domainName : refreshDomainList) {
            JWSDomain jwsDomain = changeLogStore.getServerJWSDomain(domainName);
            if (jwsDomain == null) {
                continue;
            }
            processJWSDomain(jwsDomain, true);
        }
    }

    // Internal
    boolean processJWSDomains(List<JWSDomain> jwsDomains) {

        // if we have received no data from ZMS server then we're not
        // going to update our last modification time, and instead we'll
        // just continue using the old one until we get some updates
        // from ZMS Server

        if (jwsDomains == null || jwsDomains.isEmpty()) {
            LOGGER.info("No updates received from ZMS Server");
            return true;
        }

        // we're going to return success as long as one of the
        // domains was successfully processed, otherwise there is
        // no point of retrying all domains over and over again

        boolean result = false;
        for (JWSDomain jwsDomain : jwsDomains) {
            if (processJWSDomain(jwsDomain, true)) {
                result = true;
            }
        }

        return result;
    }

    public boolean processJWSDomainUpdates() {

        StringBuilder lastModTimestamp = new StringBuilder(128);
        List<JWSDomain> jwsDomains = changeLogStore.getUpdatedJWSDomains(lastModTimestamp);

        // if our data back was null and the last mod timestamp
        // is also empty then we had a failure

        if (jwsDomains == null && lastModTimestamp.length() == 0) {
            return false;
        }

        // process all of our received updated domains

        boolean result = processJWSDomains(jwsDomains);
        if (result) {
            changeLogStore.setLastModificationTimestamp(lastModTimestamp.toString());
        }

        return result;
    }

    String generateServiceKeyName(String domain, String service, String keyId) {
        if (domain != null) {
            domain = domain.toLowerCase();
        }
        if (service != null) {
            service = service.toLowerCase();
        }
        if (keyId != null) {
            keyId = keyId.toLowerCase();
        }
        return domain + "." + service + "_" + keyId;
    }

    static boolean isZtsJwkFromSysAuth(final String jwkSource) {
        if (ZTSConsts.ZTS_JWK_SOURCE_SYS_AUTH.equalsIgnoreCase(jwkSource)) {
            return true;
        }
        if (ZTSConsts.ZTS_JWK_SOURCE_ATHENZ_CONF.equalsIgnoreCase(jwkSource)) {
            return false;
        }
        throw new IllegalArgumentException("Invalid " + ZTSConsts.ZTS_PROP_JWK_SOURCE + " value: " + jwkSource);
    }

    /**
     * Indicates whether the ZTS JWK lists are sourced from the sys.auth.zts service identity.
     * @return true if the jwk source is sys.auth, false if athenz.conf
     */
    public boolean isZtsJwkFromSysAuth() {
        return ztsJwkFromSysAuth;
    }

    /**
     * Returns the version of the ZTS JWK lists, incremented on every rebuild from sys.auth.zts.
     * @return jwk list version, 0 if never rebuilt
     */
    public long getZtsJwkVersion() {
        return ztsJwkVersion;
    }

    /**
     * Sets the public keys (ybase64 encoded PEM) of the keys ZTS is currently signing with.
     * When sourcing JWKs from sys.auth, these keys are always published with their actual
     * value, and the lists are rebuilt from the cached sys.auth domain if already loaded.
     * @param publicKeys signing public keys
     * @throws IllegalArgumentException if sourcing JWKs from sys.auth and key ids are not distinct
     */
    public void setZtsSigningPublicKeys(final List<PublicKeyEntry> publicKeys) {
        if (ztsJwkFromSysAuth && publicKeys != null) {
            final Set<String> keyIds = new HashSet<>();
            for (PublicKeyEntry publicKey : publicKeys) {
                if (!keyIds.add(publicKey.getId())) {
                    throw new IllegalArgumentException("ZTS signing keys must have distinct key ids when "
                            + ZTSConsts.ZTS_PROP_JWK_SOURCE + "=" + ZTSConsts.ZTS_JWK_SOURCE_SYS_AUTH
                            + ", duplicate key id: " + publicKey.getId());
                }
            }
        }
        synchronized (ztsJwkMutex) {
            ztsSigningPublicKeys = publicKeys == null ? Collections.emptyList() : List.copyOf(publicKeys);
            if (!ztsJwkFromSysAuth) {
                return;
            }

            // read the cached domain under the lock: addDomainToCache stores a new domain
            // before rebuilding under this lock, so this forced rebuild can never be
            // applied after, and overwrite, the rebuild from a newer domain

            final DataCache sysAuthCache = getCacheStore().getIfPresent(ATHENZ_SYS_DOMAIN);
            if (sysAuthCache != null) {
                updateZtsJwkFromSysAuth(sysAuthCache.getDomainData(), true);
            }
        }
    }

    public JWKList getZtsJWKList(Boolean rfc) {
        return rfc == Boolean.TRUE ? ztsJWKListStrictRFC : ztsJWKList;
    }

    public JWKList getZmsJWKList(Boolean rfc) {
        return rfc == Boolean.TRUE ? zmsJWKListStrictRFC : zmsJWKList;
    }

    boolean loadAthenzPublicKeys() {

        final String rootDir = ZTSImpl.getRootDir();
        String confFileName = System.getProperty(PROP_ATHENZ_CONF,
                rootDir + "/conf/athenz/athenz.conf");
        Path path = Paths.get(confFileName);
        AthenzConfig conf;
        try {
            conf = JSON.fromBytes(Files.readAllBytes(path), AthenzConfig.class);
            final ArrayList<com.yahoo.athenz.zms.PublicKeyEntry> zmsPublicKeys = conf.getZmsPublicKeys();
            if (zmsPublicKeys == null) {
                LOGGER.error("Conf file {} has no ZMS Public keys", confFileName);
                return false;
            }
            for (com.yahoo.athenz.zms.PublicKeyEntry publicKey : zmsPublicKeys) {
                final String id = publicKey.getId();
                final String key = publicKey.getKey();
                if (key == null || id == null) {
                    LOGGER.error("Missing required zms public key attributes: {}/{}", id, key);
                    continue;
                }
                zmsPublicKeyCache.put(id, Crypto.loadPublicKey(Crypto.ybase64DecodeString(key)));
            }
            if (zmsPublicKeyCache.size() == 0) {
                LOGGER.error("No valid public ZMS keys in conf file: {}", confFileName);
                return false;
            }
            loadZmsJwk(zmsPublicKeys);

            final ArrayList<com.yahoo.athenz.zms.PublicKeyEntry> ztsPublicKeys = conf.getZtsPublicKeys();
            if (ztsPublicKeys == null) {
                LOGGER.error("Conf file {} has no ZTS Public keys", confFileName);
                return false;
            }
            if (!loadZtsJwk(ztsPublicKeys)) {
                LOGGER.error("No valid public ZTS keys in conf file: {}", confFileName);
                return false;
            }
        } catch (IOException ex) {
            LOGGER.error("Unable to parse conf file {}, error: {}", confFileName, ex.getMessage());
            return false;
        }
        return true;
    }

    JwkLists buildJwkLists(List<com.yahoo.athenz.zms.PublicKeyEntry> keys) {
        final List<JWK> tmpJwkList = new ArrayList<>();
        final List<JWK> tmpJwkListStrictRFC = new ArrayList<>();
        for (com.yahoo.athenz.zms.PublicKeyEntry publicKey : keys) {
            final String id = publicKey.getId();
            final String key = publicKey.getKey();
            if (key == null || id == null) {
                LOGGER.error("Missing required public key attributes: {}/{}", id, key);
                continue;
            }
            final JWK jwk = getJWK(key, id, false);
            if (jwk != null) {
                tmpJwkList.add(jwk);
            }
            final JWK jwkRfc = getJWK(key, id, true);
            if (jwkRfc != null) {
                tmpJwkListStrictRFC.add(jwkRfc);
            }
            if (jwk == null || jwkRfc == null) {
                LOGGER.warn("Unable to convert public key id: {} to jwk", id);
            }
        }
        return new JwkLists(tmpJwkList, tmpJwkListStrictRFC);
    }

    boolean loadZmsJwk(ArrayList<com.yahoo.athenz.zms.PublicKeyEntry> keys) {
        final JwkLists jwkLists = buildJwkLists(keys);
        if (jwkLists.isEmpty()) {
            return false;
        }
        zmsJWKList.setKeys(jwkLists.keys());
        zmsJWKListStrictRFC.setKeys(jwkLists.keysStrictRFC());
        return true;
    }

    boolean loadZtsJwk(ArrayList<com.yahoo.athenz.zms.PublicKeyEntry> keys) {
        final JwkLists jwkLists = buildJwkLists(keys);
        if (jwkLists.isEmpty()) {
            return false;
        }
        ztsJWKList = new JWKList().setKeys(jwkLists.keys());
        ztsJWKListStrictRFC = new JWKList().setKeys(jwkLists.keysStrictRFC());
        return true;
    }

    static List<PublicKeyEntry> getSysAuthZtsPublicKeys(final DomainData domainData) {
        final ServiceIdentity ztsService = domainData.getServices() == null ? null :
                domainData.getServices().stream()
                        .filter(service -> ZTS_SYS_AUTH_SERVICE.equalsIgnoreCase(service.getName()))
                        .findFirst().orElse(null);
        return ztsService == null || ztsService.getPublicKeys() == null ?
                Collections.emptyList() : ztsService.getPublicKeys();
    }

    /**
     * Indicates whether the cached sys.auth.zts service publishes the given public key
     * under the same key id.
     * @param publicKey public key entry with ybase64 encoded PEM key
     * @return true if sys.auth.zts has an entry with the same id and the same key
     */
    public boolean isZtsPublicKeyPublished(final PublicKeyEntry publicKey) {
        final DataCache sysAuthCache = getCacheStore().getIfPresent(ATHENZ_SYS_DOMAIN);
        if (sysAuthCache == null) {
            return false;
        }
        return getSysAuthZtsPublicKeys(sysAuthCache.getDomainData()).stream()
                .anyMatch(published -> Objects.equals(published.getId(), publicKey.getId())
                        && isSamePublicKey(published, publicKey));
    }

    void updateZtsJwkFromSysAuth(final DomainData domainData, boolean force) {

        final List<PublicKeyEntry> publicKeys = getSysAuthZtsPublicKeys(domainData);

        final Map<String, String> keyMap = new HashMap<>();
        for (PublicKeyEntry publicKey : publicKeys) {
            keyMap.put(publicKey.getId(), publicKey.getKey());
        }

        synchronized (ztsJwkMutex) {

            if (!force && keyMap.equals(ztsSysAuthPublicKeys)) {
                return;
            }

            if (buildJwkLists(publicKeys).isEmpty()) {
                LOGGER.error("No valid public keys for {}, keeping current zts jwk lists", ZTS_SYS_AUTH_SERVICE);
                metric.increment(METRIC_JWK_REBUILD_REJECTED);
                return;
            }

            final JwkLists jwkLists = buildJwkLists(mergeSigningPublicKeys(publicKeys));
            final Set<String> oldKeyIds = jwkKeyIds(ztsJWKList.getKeys());
            final Set<String> newKeyIds = jwkKeyIds(jwkLists.keys());

            ztsJWKList = new JWKList().setKeys(jwkLists.keys());
            ztsJWKListStrictRFC = new JWKList().setKeys(jwkLists.keysStrictRFC());
            ztsSysAuthPublicKeys = keyMap;
            ztsJwkVersion += 1;

            final Set<String> added = new TreeSet<>(newKeyIds);
            added.removeAll(oldKeyIds);
            final Set<String> removed = new TreeSet<>(oldKeyIds);
            removed.removeAll(newKeyIds);
            LOGGER.info("ZTS jwk lists updated from {}: added={} removed={}", ZTS_SYS_AUTH_SERVICE, added, removed);
        }
    }

    List<PublicKeyEntry> mergeSigningPublicKeys(List<PublicKeyEntry> publicKeys) {

        final Map<String, PublicKeyEntry> merged = new LinkedHashMap<>();
        for (PublicKeyEntry publicKey : publicKeys) {
            merged.put(publicKey.getId(), publicKey);
        }
        for (PublicKeyEntry signingKey : ztsSigningPublicKeys) {
            final PublicKeyEntry publishedKey = merged.get(signingKey.getId());
            if (publishedKey == null) {
                LOGGER.error("Active signing key id: {} missing from {}, publishing it",
                        signingKey.getId(), ZTS_SYS_AUTH_SERVICE);
            } else if (!isSamePublicKey(publishedKey, signingKey)) {
                LOGGER.error("Active signing key id: {} has a different key in {}, publishing the signing key",
                        signingKey.getId(), ZTS_SYS_AUTH_SERVICE);
            } else {
                continue;
            }
            metric.increment(METRIC_JWK_SIGNING_KEY_MISMATCH);
            merged.put(signingKey.getId(), signingKey);
        }
        return new ArrayList<>(merged.values());
    }

    boolean isSamePublicKey(PublicKeyEntry publishedKey, PublicKeyEntry signingKey) {
        if (publishedKey.getKey() == null) {
            return false;
        }
        final JWK publishedJwk = getJWK(publishedKey.getKey(), publishedKey.getId(), false);
        return publishedJwk != null && publishedJwk.equals(getJWK(signingKey.getKey(), signingKey.getId(), false));
    }

    static Set<String> jwkKeyIds(List<JWK> keys) {
        if (keys == null) {
            return Collections.emptySet();
        }
        return keys.stream().map(JWK::getKid).collect(Collectors.toSet());
    }

    @SuppressWarnings("rawtypes")
    String getCurveName(org.bouncycastle.jce.spec.ECParameterSpec ecParameterSpec, boolean rfc) {

        String curveName = null;
        for (Enumeration names = ECNamedCurveTable.getNames(); names.hasMoreElements();) {

            final String name = (String) names.nextElement();
            final X9ECParameters params = ECNamedCurveTable.getByName(name);

            if (params.getN().equals(ecParameterSpec.getN())
                    && params.getH().equals(ecParameterSpec.getH())
                    && params.getCurve().equals(ecParameterSpec.getCurve())
                    && params.getG().equals(ecParameterSpec.getG())) {
                curveName = name;
                break;
            }
        }

        return rfc ? rfcEllipticCurveName(curveName) : curveName;
    }

    public JWK getJWK(final String pemKey, final String keyId, boolean rfc) {

        PublicKey publicKey;

        try {
            publicKey = Crypto.loadPublicKey(Crypto.ybase64DecodeString(pemKey));
        } catch (Exception ex) {
            LOGGER.error("Invalid public key: {}", ex.getMessage());
            return null;
        }

        JWK jwk = null;
        final Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();

        switch (publicKey.getAlgorithm()) {
            case ZTSConsts.RSA:
                jwk = new JWK();
                jwk.setKid(keyId);
                jwk.setUse("sig");
                jwk.setKty("RSA");
                final RSAPublicKey rsaPublicKey = (RSAPublicKey) publicKey;
                jwk.setAlg(Crypto.getRSAJwkAlgorithm(rsaPublicKey.getModulus().bitLength(),
                        ServerPrivateKey.isRsaUseRS256()));
                jwk.setN(new String(encoder.encode(Crypto.toIntegerBytes(rsaPublicKey.getModulus(), rfc))));
                jwk.setE(new String(encoder.encode(Crypto.toIntegerBytes(rsaPublicKey.getPublicExponent(), rfc))));
                break;
            case ZTSConsts.ECDSA:
                final ECPublicKey ecPublicKey = (ECPublicKey) publicKey;
                final org.bouncycastle.jce.spec.ECParameterSpec ecSpec = EC5Util.convertSpec(ecPublicKey.getParams());
                final String rfcCurveName = getCurveName(ecSpec, true);

                // a jwk without crv is invalid and jwks parsers (e.g. nimbus) reject
                // the whole key set because of it, so we skip such keys

                if (rfcCurveName == null) {
                    LOGGER.warn("Unrecognized curve for EC public key id: {}", keyId);
                    return null;
                }
                jwk = new JWK();
                jwk.setKid(keyId);
                jwk.setUse("sig");
                jwk.setKty("EC");
                jwk.setAlg(Crypto.getECJwsAlgorithm(rfcCurveName));
                final ECPoint ecPoint = ecPublicKey.getW();
                final int coordinateSize = (ecPublicKey.getParams().getCurve().getField().getFieldSize() + 7) / 8;
                jwk.setX(new String(encoder.encode(Crypto.getECCoordinateBytes(ecPoint.getAffineX(), coordinateSize, rfc))));
                jwk.setY(new String(encoder.encode(Crypto.getECCoordinateBytes(ecPoint.getAffineY(), coordinateSize, rfc))));
                jwk.setCrv(rfc ? rfcCurveName : getCurveName(ecSpec, false));
                break;
        }

        return jwk;
    }

    /**
     * Mapping from curve names used by the crypto libraries
     * to RFC defined values. The valid values for JWKs are defined
     *     https://tools.ietf.org/html/rfc7518
     * and the mapping between alias curve names is taken from
     *     https://tools.ietf.org/html/rfc4492
     *              secp256r1   |  prime256v1   |   NIST P-256
     *              secp384r1   |               |   NIST P-384
     *              secp521r1   |               |   NIST P-521
     * @param curveName curve name used by the crypt library
     * @return rfc defined curve name
     */
    String rfcEllipticCurveName(final String curveName) {

        if (curveName == null) {
            return null;
        }

        String rfcCurveName;
        switch (curveName) {
            case "prime256v1":
            case "secp256r1":
                rfcCurveName = "P-256";
                break;
            case "secp384r1":
                rfcCurveName = "P-384";
                break;
            case "secp521r1":
                rfcCurveName = "P-521";
                break;
            default:
                // if we have no defined rfc curve name
                // then we'll just return the value as is
                rfcCurveName = curveName;
        }

        return rfcCurveName;
    }

    /**
     * This function processes the local domains after comparing the list
     * against the list from ZMS and returns the number of bad domains
     * that it has encountered. If the value is -1 then it indicates to
     * the caller that the full local list was bad so the caller should
     * initiate a full resync.
     * @param localDomainList list of local domain from its storage
     * @return -1 if full resync is needed, 0 if no errors, otherwise
     *  the number of bad domains
     */
    int processLocalDomains(List<String> localDomainList) {

        /* we can't have a lastModTime set if we have no local
         * domains - in this case we're going to reset */

        if (localDomainList.isEmpty()) {
            return -1;
        }

        /* first we need to retrieve the list of domains from ZMS so we
         * know what domains have been deleted already (if any).
         * If we get no response from ZMS, we're not going to stop
         * ZTS from coming up with its local files */

        Set<String> zmsDomainList = changeLogStore.getServerDomainList();

        int badDomains = 0;
        for (String domainName : localDomainList) {

            /* make sure this domain is still active in ZMS otherwise
             * we'll just remove our local copy. if we were not able
             * to fetch the domain list from ZMS at this time, we'll
             * just defer the cleanup at the next check */

            if (zmsDomainList != null && !zmsDomainList.contains(domainName)) {

                if (LOGGER.isDebugEnabled()) {
                    LOGGER.debug("Removing local domain: {}. Domain not in ZMS anymore.", domainName);
                }

                deleteDomain(domainName);
                continue;
            }

            /* if we get a failure when processing a local domain then it
             * indicates that we had an invalid domain file (possibly
             * corrupted or hacked). In this case we're going to drop
             * everything and request a full refresh from ZMS only if the
             * change log store supports that functionality. Otherwise,
             * we're going to just skip the domain and continue. */

            if (!processLocalDomain(domainName)) {
                if (changeLogStore.supportsFullRefresh()) {
                    return -1;
                } else {
                    badDomains += 1;
                }
            }
        }

        /* if more than 1/4 of our domains are bad then we have some
         * issue that needs to be addressed so we're going to return failure */

        if (badDomains > localDomainList.size() / 4) {
            LOGGER.error("Too many invalid domains: {} out of {}", badDomains, localDomainList.size());
            return -1;
        }

        return badDomains;
    }

    boolean processLocalDomain(String domainName) {
        return jwsDomainSupport ? processLocalJWSDomain(domainName) : processLocalSignedDomain(domainName);
    }

    public void init() {

        /* now let's retrieve the list of locally saved domains */

        List<String> localDomainList = changeLogStore.getLocalDomainList();

        /* if we are not able to successfully process our local domains
         * then we're going to ask our store to reset the changes
         * and give us the list of all domains from ZMS */

        int badDomains = processLocalDomains(localDomainList);
        if (badDomains == -1) {

            changeLogStore.setLastModificationTimestamp(null);

            /* if we have decided that we need to a full refresh
             * we need to clean up and remove any cached domains */

            for (String domainName : localDomainList) {
                deleteDomain(domainName);
            }
        }

        /* after our local files have been processed now we need to
         * retrieve the domains that were modified since the last
         * modification time */

        if (!processDomainUpdates()) {
            throw new ResourceException(ResourceException.INTERNAL_SERVER_ERROR,
                    "Unable to initialize storage subsystem");
        }

        /* if we had received any errors when processing local
         * domains then we're going to run a domain check and
         * verify all domains vs their modified timestamp in zms */

        if (badDomains > 0) {
            processDomainChecks();
        }

        /* Start our monitoring thread to get changes from ZMS */

        ScheduledExecutorService scheduledThreadPool = Executors.newScheduledThreadPool(1);
        scheduledThreadPool.scheduleAtFixedRate(new DataUpdater(), updDomainRefreshTime,
                updDomainRefreshTime, TimeUnit.SECONDS);
    }

    void processDomainChecks() {
        if (jwsDomainSupport) {
            processJWSDomainChecks();
        } else {
            processSignedDomainChecks();
        }
    }

    boolean processDomainUpdates() {
        return jwsDomainSupport ? processJWSDomainUpdates() : processSignedDomainUpdates();
    }

    void processDomainRoles(DomainData domainData, DataCache domainCache) {

        List<Role> roles = domainData.getRoles();
        if (roles != null) {
            for (Role role : roles) {
                domainCache.processRole(role);
                if (isRoleCertRequired(role)) {
                    requireRoleCertCache.processRoleCache(role);
                } else {
                    requireRoleCertCache.processRoleCacheDelete(role);
                }
            }
        }

        // Determine which roles have been deleted and should be removed from cache
        // first we're going to extract our original roles. if we don't have
        // any, then there is nothing to process, so we can return away

        DataCache dataCache = getCacheStore().getIfPresent(domainData.getName());
        if (dataCache == null) {
            return;
        }
        List<Role> originalRoles = dataCache.getDomainData().getRoles();
        if (originalRoles == null || originalRoles.isEmpty()) {
            return;
        }

        // get the set of role names in the original and updated domains to
        // compare and see which ones have been deleted

        final Set<String> newRoleNames = (roles != null) ?
                roles.stream().map(Role::getName).collect(Collectors.toSet()) : new HashSet<>();

        for (Role originalRole : originalRoles) {
            if (!newRoleNames.contains(originalRole.getName())) {
                requireRoleCertCache.processRoleCacheDelete(originalRole);
            }
        }
    }

    private boolean isRoleCertRequired(Role role) {
        if (role == null || role.getTags() == null || role.getRoleMembers() == null) {
            return false;
        }
        TagValueList tagValueList = role.getTags().get(ZTS_ISSUE_ROLE_CERT_TAG);
        return (tagValueList != null && tagValueList.getList() != null &&
                tagValueList.getList().contains("true"));
    }

    void processDomainGroups(DomainData domainData) {

        // get the current list of groups so we can determine
        // which groups have been deleted

        List<Group> deletedGroups = null;
        DataCache dataCache = getCacheStore().getIfPresent(domainData.getName());
        if (dataCache != null) {
            deletedGroups = dataCache.getDomainData().getGroups();
        }

        List<Group> groups = domainData.getGroups();
        if (groups != null) {
            for (Group group : groups) {

                // first remove the group from our original list
                // since it's not deleted

                if (deletedGroups != null) {
                    deletedGroups.removeIf(item -> item.getName().equalsIgnoreCase(group.getName()));
                }

                // now process our group

                processGroup(group);
            }
        }

        // before returning we need to process our deleted groups

        if (deletedGroups != null) {
            for (Group group : deletedGroups) {
                processGroupDelete(group);
            }
        }
    }

    void processGroup(Group group) {

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("Processing group: {}", group.getName());
        }

        // if the group has null members we'll replace it with an empty set

        if (group.getGroupMembers() == null) {
            group.setGroupMembers(new ArrayList<>());
        }

        // obtain the previous list of members for the group
        // and determine the list of changes between old and new members

        List<GroupMember> originalMembers = groupMemberCache.getIfPresent(group.getName());
        List<GroupMember> curMembers = originalMembers == null ? new ArrayList<>() : new ArrayList<>(originalMembers);
        List<GroupMember> delMembers = new ArrayList<>(curMembers);
        List<GroupMember> newMembers = new ArrayList<>(group.getGroupMembers());
        List<GroupMember> updMembers = new ArrayList<>(group.getGroupMembers());

        // remove current members from new members

        AuthzHelper.removeGroupMembers(newMembers, curMembers, true);

        // remove new members from current members
        // which leaves the deleted members.

        AuthzHelper.removeGroupMembers(delMembers, group.getGroupMembers(), true);

        // now let's remove our new members from the member list to
        // get the possible list of users that need to be updated

        AuthzHelper.removeGroupMembers(updMembers, newMembers, true);

        // update the group member cache with the new members

        groupMemberCache.put(group.getName(), group.getGroupMembers());

        // first process the updated entries

        long currentTime = System.currentTimeMillis();
        for (GroupMember member : updMembers) {

            // it's possible that initially we skipped the entry because it was
            // disabled or expired so we might have no entries in the map

            List<GroupMember> groupMembers = principalGroupCache.getIfPresent(member.getMemberName());
            if (groupMembers == null) {

                // make sure we want to process this user

                if (AuthzHelper.shouldSkipGroupMember(member, currentTime)) {
                    continue;
                }

                // we'll add this member to our new list

                groupMembers = new ArrayList<>();
                groupMembers.add(member);
                principalGroupCache.put(member.getMemberName(), groupMembers);

            } else if (groupMembers.isEmpty()) {

                // make sure we want to process this user

                if (AuthzHelper.shouldSkipGroupMember(member, currentTime)) {
                    continue;
                }

                // we'll add this member to our existing list

                groupMembers.add(member);

            } else {

                // if we need to skip the entry then we'll delete the member
                // from our list otherwise we'll just update it

                if (AuthzHelper.shouldSkipGroupMember(member, currentTime)) {
                    groupMembers.removeIf(item -> item.getGroupName().equalsIgnoreCase(group.getName()));
                } else {
                    // we need to find our entry and update details. if we don't
                    // find our member in the list, then we need to add it

                    boolean memberNotFound = true;
                    for (GroupMember mbr : groupMembers) {
                        if (mbr.getGroupName().equalsIgnoreCase(group.getName())) {
                            mbr.setExpiration(member.getExpiration());
                            mbr.setSystemDisabled(member.getSystemDisabled());
                            mbr.setActive(member.getActive());
                            mbr.setApproved(member.getApproved());
                            memberNotFound = false;
                            break;
                        }
                    }
                    if (memberNotFound) {
                        groupMembers.add(member);
                    }
                }
            }
        }

        // now let's add our new members

        for (GroupMember member : newMembers) {

            // skip any disabled and expired users

            if (AuthzHelper.shouldSkipGroupMember(member, currentTime)) {
                continue;
            }

            List<GroupMember> groupMembers = principalGroupCache.getIfPresent(member.getMemberName());
            if (groupMembers == null) {
                groupMembers = new ArrayList<>();
                principalGroupCache.put(member.getMemberName(), groupMembers);
            }
            groupMembers.add(member);
        }

        // process deleted members from the group

        processGroupDeletedMembers(group.getName(), delMembers);
    }

    void processGroupDeletedMembers(final String groupName, List<GroupMember> deletedMembers) {

        // if the group has no members then we have nothing to do

        if (deletedMembers == null) {
            return;
        }

        for (GroupMember member : deletedMembers) {
            List<GroupMember> groupMembers = principalGroupCache.getIfPresent(member.getMemberName());
            if (groupMembers == null) {
                continue;
            }
            groupMembers.removeIf(item -> item.getGroupName().equalsIgnoreCase(groupName));
        }
    }

    void processGroupDelete(Group group) {

        // first remove the group from our cache

        groupMemberCache.invalidate(group.getName());

        // delete all the members from our cache objects

        processGroupDeletedMembers(group.getName(), group.getGroupMembers());
    }

    void processDomainPolicies(DomainData domainData, DataCache domainCache) {

        com.yahoo.athenz.zms.SignedPolicies signedPolicies = domainData.getPolicies();
        if (signedPolicies == null) {
            return;
        }

        com.yahoo.athenz.zms.DomainPolicies domainPolicies = signedPolicies.getContents();
        if (domainPolicies == null) {
            return;
        }

        List<com.yahoo.athenz.zms.Policy> policies = domainPolicies.getPolicies();
        if (policies == null) {
            return;
        }

        List<Role> roles = domainData.getRoles();
        HashMap<String, Role> roleMap  = new HashMap<>();
        for (Role role : roles) {
            roleMap.put(role.getName(), role);
        }
        for (com.yahoo.athenz.zms.Policy policy : policies) {

            // ignore any inactive/multi-version policies

            if (policy.getActive() == Boolean.FALSE) {
                continue;
            }

            domainCache.processPolicy(domainData.getName(), policy, roleMap);
        }
    }

    private static String sha256Hex(final String content) {
        try {
            return new SignatureHasher(SignatureHasher.Algorithm.SHA256).hashFileHex(content);
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    boolean validatePolicyBundleFiles(PolicyBundle bundle) {

        // the zms signature covers the sha-256 digest of each file
        // so we need to verify that the content matches the digest

        List<PolicyBundleFile> files = bundle.getFiles();
        if (files == null || files.isEmpty()) {
            LOGGER.error("validatePolicyBundleFiles: bundle {} has no files", bundle.getName());
            return false;
        }
        for (PolicyBundleFile file : files) {
            final String digest = file.getContent() == null ? null : sha256Hex(file.getContent());
            if (digest == null || !digest.equals(file.getSha256())) {
                LOGGER.error("validatePolicyBundleFiles: bundle {} file {} digest mismatch",
                        bundle.getName(), file.getPath());
                return false;
            }
        }
        return true;
    }

    void processDomainPolicyBundles(DomainData domainData, DataCache domainCache) {

        List<PolicyBundle> bundles = domainData.getPolicyBundles();
        if (bundles == null || bundles.isEmpty()) {
            return;
        }

        // the bundles are part of the domain data and thus covered by
        // the domain signature that has already been validated. we still
        // verify that the file digests match the content. a bundle that
        // fails validation is skipped but the rest of the domain data
        // is still processed

        final String domainName = domainData.getName();
        final String bundlePrefix = domainName + ServerCommonConsts.BUNDLE_SEP;
        for (PolicyBundle bundle : bundles) {
            if (bundle.getActive() == Boolean.FALSE || bundle.getName() == null
                    || !bundle.getName().startsWith(bundlePrefix)) {
                LOGGER.error("skipping bundle {}, active state: {}", bundle.getName(),
                    bundle.getActive());
                continue;
            }
            if (!validatePolicyBundleFiles(bundle)) {
                metric.increment("bundle_validation_failure", domainName);
                continue;
            }
            domainCache.addPolicyBundle(bundle.getName().substring(bundlePrefix.length()), bundle);
        }
    }

    void processDomainServiceIdentities(DomainData domainData, DataCache domainCache) {

        List<com.yahoo.athenz.zms.ServiceIdentity> services = domainData.getServices();
        if (services == null) {
            return;
        }

        for (com.yahoo.athenz.zms.ServiceIdentity service : services) {
            domainCache.processServiceIdentity(service);
        }
    }

    void processDomainEntities(DomainData domainData, DataCache domainCache) {

        List<com.yahoo.athenz.zms.Entity> entities = domainData.getEntities();
        if (entities == null) {
            return;
        }

        for (com.yahoo.athenz.zms.Entity entity : entities) {
            domainCache.processEntity(entity, domainData.getName());
        }
    }

    public void processDomainData(DomainData domainData) {
        processDomainData(domainData, true);
    }

    /**
     * Process the domain data and update the cache
     * @param domainData domain data
     * @param policyBundlesAuthenticated true if the domain data was
     *        received in a verified jws payload. The legacy signed domain
     *        signature does not cover the policy bundles so bundles are
     *        only accepted from jws domains
     */
    public void processDomainData(DomainData domainData, boolean policyBundlesAuthenticated) {

        // generate our cache object */

        DataCache domainCache = new DataCache();

        // process the roles for this domain */

        processDomainRoles(domainData, domainCache);

        // process the groups for this domain */

        processDomainGroups(domainData);

        // process the policies for this domain */

        processDomainPolicies(domainData, domainCache);

        // next process the service identities

        processDomainServiceIdentities(domainData, domainCache);

        // process entities

        processDomainEntities(domainData, domainCache);

        // process policy bundles

        if (policyBundlesAuthenticated) {
            processDomainPolicyBundles(domainData, domainCache);
        } else if (domainData.getPolicyBundles() != null && !domainData.getPolicyBundles().isEmpty()) {
            LOGGER.error("ignoring policy bundles of domain {}: not received in a signed jws domain - "
                    + "enable athenz.zts.zms_domain_jws_support", domainData.getName());
        }

        // Athenz System domain special role processing

        processSystemBehaviorRoles(domainData, domainCache);

        // save the full domain object with the cache entry itself
        // since we need to that information to handle
        //getServiceIdentity and getServiceIdentityList requests

        domainCache.setDomainData(domainData);

        // add the entry to the cache and struct store

        addDomainToCache(domainData.getName(), domainCache);
    }

    private void processSystemBehaviorRoles(DomainData domainData, DataCache domainCache) {
        domainCache.processSystemBehaviorRoles(domainData);
    }

    boolean validDomainListResponse(Set<String> zmsDomainList) {

        /* we're doing some basic validation to make sure our
         * retrieved zms domain list is correct. At minimum our
         * list must not be empty and include our sys.auth
         * domain */

        if (zmsDomainList.isEmpty()) {
            return false;
        }

        return zmsDomainList.contains(ATHENZ_SYS_DOMAIN);
    }

    // API
    public boolean processDomainDeletes() {

        /* first let's retrieve the list domains loaded into
         * our local cache */

        ArrayList<String> localDomainList = new ArrayList<>(getCacheStore().asMap().keySet());
        if (localDomainList.isEmpty()) {
            return true;
        }

        /* now retrieve the list of domains from ZMS */

        Set<String> zmsDomainList = changeLogStore.getServerDomainList();
        if (zmsDomainList == null) {
            return false;
        }

        /* make sure we don't have an empty list response
         * from ZMS that would cause all of our domains
         * to be deleted */

        if (!validDomainListResponse(zmsDomainList)) {
            return false;
        }

        /* go through each local domain and if it doesn't
         * exist in the list returned from ZMS we're going to
         * delete that domain from our cache and change log store */

        for (String domainName : localDomainList) {

            if (!zmsDomainList.contains(domainName)) {
                if (LOGGER.isDebugEnabled()) {
                    LOGGER.debug("Removing local domain: {}. Domain not in ZMS anymore.", domainName);
                }
                deleteDomain(domainName);
            }
        }

        return true;
    }

    boolean processDomainCheck(final DomainData localDomainData, final DomainData zmsDomainData) {

        // we're going to handle three cases for processing the domain

        // 1. the domain is not in our cache but it is enabled in zms

        if (localDomainData == null) {
            return zmsDomainData.getEnabled() != Boolean.FALSE;
        }

        // the domain is in our cache
        //    2. it's disabled in zms so we need process and clean up our cache
        //    3. the zms domain modification timestamp is later than local copy

        return zmsDomainData.getEnabled() == Boolean.FALSE || localDomainData.getModified().millis() < zmsDomainData.getModified().millis();
    }

    // Internal
    void deleteDomain(final String domainName) {

        /* first delete all groups for this domain */

        processDeleteDomainGroups(domainName);

        /* delete requireRoleCertCache associations */

        cleanRequireRoleCertCache(domainName);

        /* first delete our data from the cache */

        deleteDomainFromCache(domainName);

        /* then delete it from the struct store */

        changeLogStore.removeLocalDomain(domainName);
    }

    void cleanRequireRoleCertCache(final String domainName) {

        // get the current list of roles so we can determine
        // which roles have been deleted

        DataCache dataCache = getCacheStore().getIfPresent(domainName);
        if (dataCache == null) {
            return;
        }

        List<Role> deletedRoles = dataCache.getDomainData().getRoles();
        if (deletedRoles == null) {
            return;
        }
        for (Role role : deletedRoles) {
            requireRoleCertCache.processRoleCacheDelete(role);
        }
    }

    void processDeleteDomainGroups(final String domainName) {

        // get the current list of groups so we can determine
        // which groups have been deleted

        DataCache dataCache = getCacheStore().getIfPresent(domainName);
        if (dataCache == null) {
            return;
        }

        List<Group> deletedGroups = dataCache.getDomainData().getGroups();
        if (deletedGroups == null) {
            return;
        }

        for (Group group : deletedGroups) {
            processGroupDelete(group);
        }
    }

    // API
    public DomainData getDomainData(String name) {

        DataCache data = getCacheStore().getIfPresent(name);
        if (data == null) {
            return null;
        }
        return data.getDomainData();
    }

    // Internal
    void addHostEntries(Map<String, Set<String>> hostMap) {

        if (hostMap == null || hostMap.isEmpty()) {
            return;
        }

        for (Map.Entry<String, Set<String>> entry : hostMap.entrySet()) {
            List<String> services = hostCache.computeIfAbsent(entry.getKey(), k -> new ArrayList<>());
            services.addAll(entry.getValue());
        }
    }

    // Internal
    void removeHostEntries(Map<String, Set<String>> hostMap) {

        if (hostMap == null || hostMap.isEmpty()) {
            return;
        }

        for (Map.Entry<String, Set<String>> entry : hostMap.entrySet()) {
            List<String> services = hostCache.get(entry.getKey());
            if (services != null) {
                services.removeAll(entry.getValue());
            }
        }
    }

    // Internal
    void addPublicKeys(Map<String, String> publicKeyMap) {

        if (publicKeyMap == null || publicKeyMap.isEmpty()) {
            return;
        }

        publicKeyCache.putAll(publicKeyMap);
    }

    // Internal
    void removePublicKeys(Map<String, String> publicKeyMap) {

        if (publicKeyMap == null || publicKeyMap.isEmpty()) {
            return;
        }

        for (Map.Entry<String, String> entry : publicKeyMap.entrySet()) {
            publicKeyCache.remove(entry.getKey());
            svcPublicKeyCache.invalidate(entry.getKey());
        }
    }

    // Internal
    public void addDomainToCache(String name, DataCache dataCache) {

        /* before update the cache store with our updated data
         * we need to remove the old data host and public key sets */

        DataCache oldDataCache = getCacheStore().getIfPresent(name);

        try {
            hostWLock.lock();
            if (oldDataCache != null) {
                removeHostEntries(oldDataCache.getHostMap());
            }
            addHostEntries(dataCache.getHostMap());
        } finally {
            hostWLock.unlock();
        }

        try {
            pkeyWLock.lock();
            if (oldDataCache != null) {
                removePublicKeys(oldDataCache.getPublicKeyMap());
            }
            addPublicKeys(dataCache.getPublicKeyMap());
        } finally {
            pkeyWLock.unlock();
        }

        /* now let's see if we have a cloud account defined
         * and update accordingly */

        if (getCloudStore() != null) {
            getCloudStore().updateAwsAccount(name, dataCache.getDomainData().getAccount());
            getCloudStore().updateAzureSubscription(name, dataCache.getDomainData().getAzureSubscription(), dataCache.getDomainData().getAzureTenant(), dataCache.getDomainData().getAzureClient());
            getCloudStore().updateGCPProject(name, dataCache.getDomainData().getGcpProject(), dataCache.getDomainData().getGcpProjectNumber());
        }

        /* update the cache for the given domain */

        getCacheStore().put(name, dataCache);

        /* if configured, rebuild our published zts keys from sys.auth.zts */

        if (ztsJwkFromSysAuth && ATHENZ_SYS_DOMAIN.equals(name)) {
            updateZtsJwkFromSysAuth(dataCache.getDomainData(), false);
        }
    }

    // Internal
    void deleteDomainFromCache(String name) {

        /* before we delete the domain from our cache, we need to
         * remove the old data host and public key sets */

        DataCache data = getCacheStore().getIfPresent(name);
        if (data == null) {
            return;
        }

        try {
            hostWLock.lock();
            removeHostEntries(data.getHostMap());
        } finally {
            hostWLock.unlock();
        }

        try {
            pkeyWLock.lock();
            removePublicKeys(data.getPublicKeyMap());
        } finally {
            pkeyWLock.unlock();
        }

        getCacheStore().invalidate(name);
    }

    // Internal
    void processStandardMembership(Set<MemberRole> memberRoles, String rolePrefix, String[] requestedRoleList,
            boolean fullNameMatch, Set<String> accessibleRoles, boolean keepFullName) {

        /* if we have no member roles, then we haven't added anything
         * to our return result list */

        if (memberRoles == null) {
            return;
        }

        long currentTime = System.currentTimeMillis();
        for (MemberRole memberRole : memberRoles) {

            // before adding to the list make sure the user
            // hasn't expired

            long expiration = memberRole.getExpiration();
            if (expiration != 0 && expiration < currentTime) {
                continue;
            }

            addRoleToList(memberRole.getRole(), rolePrefix, requestedRoleList, fullNameMatch,
                    accessibleRoles, keepFullName);
        }
    }

    void processGroupMembership(DataCache data, final String identity, final String rolePrefix,
                                Set<String> trustedResources, String[] requestedRoleList, Set<String> accessibleRoles,
                                boolean keepFullName) {

        // get the list of groups that a given identity is part of

        List<GroupMember> groupMembers = principalGroupCache.getIfPresent(identity);
        if (groupMembers == null || groupMembers.isEmpty()) {
            return;
        }

        // go through the group list and see if any of the groups
        // the user is included in applies to the given domain role

        long currentTime = System.currentTimeMillis();
        for (GroupMember member : groupMembers) {

            // skip any members that have already expired

            if (AuthzHelper.isMemberExpired(member.getExpiration(), currentTime)) {
                continue;
            }

            // skip any that have no member roles

            final Set<MemberRole> groupMemberRoleSet = data.getMemberRoleSet(member.getGroupName());
            if (groupMemberRoleSet == null) {
                continue;
            }

            // process the role as a standard identity check

            if (trustedResources == null) {
                processStandardMembership(groupMemberRoleSet, rolePrefix, requestedRoleList,
                        false, accessibleRoles, keepFullName);
            } else {
                for (String resource : trustedResources) {

                    // in this case our resource is the role name

                    processSingleTrustedDomainRole(resource, rolePrefix, requestedRoleList,
                            groupMemberRoleSet, accessibleRoles, keepFullName);
                }
            }
        }
    }

    // API
    public List<String> getPrincipalGroups(final String identity, final String domainName, final Set<String> requestedGroups) {

        // get the list of groups that a given identity is part of

        List<GroupMember> groupMembers = principalGroupCache.getIfPresent(identity);
        if (groupMembers == null || groupMembers.isEmpty()) {
            return null;
        }

        // extract and only keep active group names from the specified domain

        List<String> groups = new ArrayList<>();
        long currentTime = System.currentTimeMillis();
        final String domainNamePrefix = domainName + AuthorityConsts.GROUP_SEP;

        for (GroupMember member : groupMembers) {

            final String groupFullName = member.getGroupName();

            // skip any members that have already expired

            if (AuthzHelper.isMemberExpired(member.getExpiration(), currentTime)) {
                continue;
            }

            // skip any members from a different domain

            if (!groupFullName.startsWith(domainNamePrefix)) {
                continue;
            }

            final String groupName = groupFullName.substring(domainNamePrefix.length());

            // skip if the given group is not in our requested set

            if (requestedGroups != null && !requestedGroups.contains(groupName)) {
                continue;
            }

            groups.add(groupName);
        }

        return groups.isEmpty() ? null : groups;
    }

    // Internal
    void processTrustMembership(DataCache data, String identity, String rolePrefix,
            String[] requestedRoleList, Set<String> accessibleRoles, boolean keepFullName) {

        Map<String, Set<String>> trustedRolesMap = data.getTrustMap();

        /* iterate through all trusted domains */

        for (Map.Entry<String, Set<String>> trustedRole : trustedRolesMap.entrySet()) {

            processTrustedDomain(getCacheStore().getIfPresent(trustedRole.getKey()),
                    identity, rolePrefix, requestedRoleList, trustedRole.getValue(),
                    accessibleRoles, keepFullName);
        }
    }

    // API
    @Override
    public DataCache getDataCache(String domainName) {
        return getCacheStore().getIfPresent(domainName);
    }

    public List<GroupMember> getGroupMembers(final String groupName) {
        return groupMemberCache.getIfPresent(groupName);
    }

    public Set<String> getRolesForPrincipal(String domainName, String principal) {

        DataCache data = getDataCache(domainName);
        if (data == null) {
            return Collections.emptySet();
        }

        // process our request and retrieve the roles for the principal

        Set<String> roles = new HashSet<>();
        getAccessibleRoles(data, domainName, principal, null, false, roles, false);
        return roles;
    }

    // API
    public void getAccessibleRoles(DataCache data, String domainName, String identity,
            String[] requestedRoleList, boolean fullNameMatch, Set<String> accessibleRoles, boolean keepFullName) {

        /* if the domain hasn't been processed then we don't have anything to do */

        if (data == null) {
            return;
        }

        final String rolePrefix = domainName + ROLE_POSTFIX;

        /* first look through the members to see if the given identity is
         * included in the list explicitly */

        processStandardMembership(data.getMemberRoleSet(identity),
                rolePrefix, requestedRoleList, fullNameMatch, accessibleRoles, keepFullName);

        /* next look at all * wildcard roles that are configured
         * for all members to access */

        processStandardMembership(data.getAllMemberRoleSet(),
                rolePrefix, requestedRoleList, fullNameMatch, accessibleRoles, keepFullName);

        /* then look at the prefix wildcard roles. in this map
         * we only process those where the key in the map is
         * a prefix of our identity */

        Map<String, Set<MemberRole>> roleSetMap = data.getPrefixMemberRoleSetMap();
        for (String identityPrefix : roleSetMap.keySet()) {
            if (identity.startsWith(identityPrefix)) {
                processStandardMembership(roleSetMap.get(identityPrefix),
                        rolePrefix, requestedRoleList, fullNameMatch, accessibleRoles, keepFullName);
            }
        }

        // now process our group membership

        processGroupMembership(data, identity, rolePrefix, null, requestedRoleList, accessibleRoles, keepFullName);

        /* finally process all the roles that have trusted domain specified */

        processTrustMembership(data, identity, rolePrefix, requestedRoleList,
                accessibleRoles, keepFullName);
    }

    // Internal
    boolean checkRoleSet(String role, Set<String> checkSet) {

        if (checkSet == null) {
            return true;
        }

        return checkSet.contains(role);
    }

    // Internal
    void addRoleToList(String role, String rolePrefix, String[] requestedRoleList,
            boolean fullNameMatch, Set<String> accessibleRoles, boolean keepFullName) {

        // any roles we return must start with the domain role prefix

        if (!role.startsWith(rolePrefix)) {
            return;
        }

        // and it must end with the suffix if requested unless we've been
        // asked to carry out a full name match

        if (requestedRoleList != null) {
            boolean matchFound = false;
            for (String requestedRole : requestedRoleList) {

                // if we're asked for a full role name match then our requested role
                // only includes the role name, so we need to match against the role
                // name component only

                matchFound = fullNameMatch ? requestedRole.equals(role.substring(rolePrefix.length())) :
                        role.endsWith(requestedRole);

                // as soon as we find a match we should stop looking

                if (matchFound) {
                    break;
                }
            }
            if (!matchFound) {
                return;
            }
        }

        // when returning the value we're going to skip the prefix

        if (keepFullName) {
            accessibleRoles.add(role);
        } else {
            accessibleRoles.add(role.substring(rolePrefix.length()));
        }
    }

    // Internal
    boolean roleMatchInSet(String role, Set<MemberRole> memberRoles) {

        String rolePattern;
        long currentTime = System.currentTimeMillis();
        for (MemberRole memberRole : memberRoles) {

            // before processing make sure the member hasn't
            // expired for this role

            long expiration = memberRole.getExpiration();
            if (expiration != 0 && expiration < currentTime) {
                continue;
            }

            // if the role does not contain any of our pattern
            // characters then we can just a regular compare

            final String roleName = memberRole.getRole();
            if (StringUtils.containsMatchCharacter(roleName)) {
                rolePattern = StringUtils.patternFromGlob(roleName);
                if (role.matches(rolePattern)) {
                    return true;
                }
            } else {
                if (role.equals(roleName)) {
                    return true;
                }
            }
        }

        return false;
    }

    // Internal
    void processSingleTrustedDomainRole(String roleName, String rolePrefix, String[] requestedRoleList,
            Set<MemberRole> memberRoles, Set<String> accessibleRoles, boolean keepFullName) {

        /* since our member role set can include wildcard domains we
         * need to match the role as opposed to a direct check if the
         * set contains the name */

        if (!roleMatchInSet(roleName, memberRoles)) {
            return;
        }

        /* now check if the role is in the resource list as well */

        addRoleToList(roleName, rolePrefix, requestedRoleList, false, accessibleRoles, keepFullName);
    }

    // Internal
    void processTrustedDomain(DataCache trustData, String identity, String rolePrefix,
            String[] requestedRoleList, Set<String> trustedResources, Set<String> accessibleRoles,
            boolean keepFullName) {

        /* verify that our data cache and list of trusted resources are valid */

        if (trustData == null || trustedResources == null) {
            return;
        }

        /* first we need to process our regular roles that include
         * our identity */

        Set<MemberRole> memberRoles = trustData.getMemberRoleSet(identity);
        if (memberRoles != null) {

            for (String resource : trustedResources) {

                /* in this case our resource is the role name */

                processSingleTrustedDomainRole(resource, rolePrefix, requestedRoleList,
                        memberRoles, accessibleRoles, keepFullName);
            }
        }

        /* next we should process all the * wildcard roles */

        memberRoles = trustData.getAllMemberRoleSet();
        if (memberRoles != null && !memberRoles.isEmpty()) {

            for (String resource : trustedResources) {

                /* in this case our resource is the role name */

                processSingleTrustedDomainRole(resource, rolePrefix, requestedRoleList,
                        memberRoles, accessibleRoles, keepFullName);
            }
        }

        /* finally we're going to process the wildcard roles
         * but we need to first confirm that our identity
         * matches to member before processing it */

        Map<String, Set<MemberRole>> roleSetMap = trustData.getPrefixMemberRoleSetMap();
        for (String identityPrefix : roleSetMap.keySet()) {
            if (identity.startsWith(identityPrefix)) {

                memberRoles = roleSetMap.get(identityPrefix);
                for (String resource : trustedResources) {

                    /* in this case our resource is the role name */

                    processSingleTrustedDomainRole(resource, rolePrefix, requestedRoleList,
                            memberRoles, accessibleRoles, keepFullName);
                }
            }
        }

        // process group membership for our delegated roles

        processGroupMembership(trustData, identity, rolePrefix, trustedResources,
                requestedRoleList, accessibleRoles, keepFullName);
    }


    public PublicKey getServicePublicKey(final String domain, final String service, final String keyId) {

        // if our public key is in our cache then we'll just return it right away

        final String publicKeyName = generateServiceKeyName(domain, service, keyId);
        PublicKey publicKey = svcPublicKeyCache.getIfPresent(publicKeyName);
        if (publicKey != null) {
            return publicKey;
        }

        // extract the public key from the pem cache

        final String pemKey = getPemPublicKey(publicKeyName);
        if (pemKey == null) {
            return null;
        }

        // convert the pem key to public key object

        try {
            publicKey = Crypto.loadPublicKey(pemKey);
            if (publicKey != null) {
                svcPublicKeyCache.put(publicKeyName, publicKey);
            }
            return publicKey;
        } catch (Exception ex) {
            LOGGER.error("Unable to load public key: {} for service: {} in domain: {}",
                    keyId, service, domain);
            return null;
        }
    }

    public String getServiceClientId(final String domainName, final String serviceName) {

        // get the domain object from our cache

        DataCache dataCache = getCacheStore().getIfPresent(domainName);
        if (dataCache == null) {
            return null;
        }
        return dataCache.getServiceIdentityClientId(serviceName);
    }

    public String getPemPublicKey(final String publicKeyName) {

        String publicKey;
        try {
            pkeyRLock.lock();
            publicKey = publicKeyCache.get(publicKeyName);
        } finally {
            pkeyRLock.unlock();
        }

        return publicKey;
    }

    // API
    public String getPublicKey(String domain, String service, String keyId) {

        final String publicKeyName = generateServiceKeyName(domain, service, keyId);
        final String publicKey = getPemPublicKey(publicKeyName);

        if (publicKey == null && LOGGER.isDebugEnabled()) {
            LOGGER.debug("Public key: {} not available", publicKeyName);
        }

        return publicKey;
    }

    // API
    public HostServices getHostServices(String host) {

        HostServices result = new HostServices().setHost(host);

        try {
            hostRLock.lock();

            /* we need to make a copy of our list as opposed to just returning
             * a reference since once we release the host read lock that list
             * can be modified by the updater thread */

            List<String> services = hostCache.get(host);
            if (services != null) {
                result.setNames(new ArrayList<>(services));
            }
        } finally {
            hostRLock.unlock();
        }

        return result;
    }

    /**
     * implements KeyStore getServiceSecret
     * @return service's secret
     */
    @Override
    public byte[] getServiceSecret(String domainName, String serviceName) {

        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("getServiceSecret: service={}.{}", domainName, serviceName);
        }

        // if encryption is not enabled or the domain/service values are null
        // then we'll return right away

        if (serviceCredsEncryptionKey == null || serviceName == null || domainName == null) {
            return null;
        }

        // for consistent handling of all requests, we're going to convert
        // all incoming object values into lower case (e.g. domain, role,
        // policy, service, etc name)

        domainName = domainName.toLowerCase();

        // get the domain object from our cache

        DataCache dataCache = getCacheStore().getIfPresent(domainName);
        if (dataCache == null) {
            return null;
        }

        // if we have no credentials for the service, we'll return right away

        final String svcCreds = dataCache.getServiceIdentityCreds(
                ResourceUtils.serviceResourceName(domainName, serviceName.toLowerCase()));
        if (StringUtil.isEmpty(svcCreds)) {
            return null;
        }

        // decrypt the credentials and return to the caller

        return Crypto.decryptWithIVIncluded(serviceCredsEncryptionAlgorithm, svcCreds, serviceCredsEncryptionKey, 16);
    }

    public CloudStore getCloudStore() {
        return cloudStore;
    }

    public void setCloudStore(CloudStore cloudStore) {
        if (this.cloudStore != null) {
            this.cloudStore.close();
        }
        this.cloudStore = cloudStore;
    }

    public Cache<String, DataCache> getCacheStore() {
        return cacheStore;
    }

    public boolean isJwsDomainSupport() {
        return jwsDomainSupport;
    }

    public Map<String, String> getPublicKeyCache() {
        return publicKeyCache;
    }

    @Override
    public List<Role> getRolesByDomain(String domain) {
        DomainData domainData = getDomainData(domain);
        if (domainData == null) {
            return new ArrayList<>();
        }

        return domainData.getRoles();
    }

    @Override
    public Role getRole(String domainName, String roleName, Boolean auditLog, Boolean expand, Boolean pending) {

        // we do not support audit log, expand, and pending flags in the data store
        // so we'll return unsupported exception if any of those flags are set

        if (auditLog == Boolean.TRUE || expand == Boolean.TRUE || pending == Boolean.TRUE) {
            throw new UnsupportedOperationException("audit log, expand, and pending flags are not supported in the zts data store");
        }

        // get the domain data from the cache

        DomainData domainData = getDomainData(domainName);
        if (domainData == null) {
            return null;
        }

        List<Role> roles = domainData.getRoles();
        if (roles == null || roles.isEmpty()) {
            return null;
        }

        final String roleFqn = ResourceUtils.roleResourceName(domainName, roleName);
        return roles.stream()
            .filter(role -> role.getName().equals(roleFqn))
            .findFirst()
            .orElse(null);
    }

    @Override
    public List<PublicKeyEntry> getPubKeysByService(String domain, String service) {
        DomainData domainData = getDomainData(domain);
        if (domainData == null) {
            LOGGER.error("domainData can not be null, domain: {}, service: {}", domain, service);
            return new ArrayList<>();
        }

        String serviceFqn = domain + "." + service;

        for (ServiceIdentity serviceIdentity: domainData.getServices()) {
            if (serviceIdentity.getName().equalsIgnoreCase(serviceFqn)) {
                return serviceIdentity.getPublicKeys();
            }
        }

        LOGGER.error("pub keys not found for domain: {}, service: {}", domain, service);
        return new ArrayList<>();
    }

    public List<String> getRolesRequireRoleCert(String principal) {
        return requireRoleCertCache.getRolesRequireRoleCert(principal);
    }

    public void setServiceCredentialsKey(SecretKey serviceCredsEncryptionKey, String serviceCredsEncryptionAlgorithm) {
        this.serviceCredsEncryptionKey = serviceCredsEncryptionKey;
        this.serviceCredsEncryptionAlgorithm = serviceCredsEncryptionAlgorithm;
    }

    class DataUpdater implements Runnable {

        @Override
        public void run() {

            if (LOGGER.isDebugEnabled()) {
                LOGGER.debug("DataUpdater: Starting data updater thread...");
            }

            try {
                processDomainUpdates();
            } catch (Throwable t) {
                LOGGER.error("DataUpdater: unable to process domain updates", t);
            }

            try {
                // check to see if we need to handle our delete domain list -
                // make sure refresh time is converted to millis

                if (System.currentTimeMillis() - lastDeleteRunTime > delDomainRefreshTime * 1000) {

                    if (LOGGER.isDebugEnabled()) {
                        LOGGER.debug("DataUpdater: Processing domain delete checks...");
                    }

                    processDomainDeletes();
                    lastDeleteRunTime = System.currentTimeMillis();
                }
            } catch (Throwable t) {
                LOGGER.error("DataUpdater: unable to process domain deletes", t);
            }

            try {
                // check to see if we need to handle our check our domain list -
                // make sure refresh time is converted to millis

                if (System.currentTimeMillis() - lastCheckRunTime > checkDomainRefreshTime * 1000) {

                    if (LOGGER.isDebugEnabled()) {
                        LOGGER.debug("DataUpdater: Processing domain modification timestamp checks...");
                    }

                    processDomainChecks();
                    lastCheckRunTime = System.currentTimeMillis();
                }

            } catch (Throwable t) {
                LOGGER.error("DataUpdater: unable to process domain checks", t);
            }
        }
    }
}
