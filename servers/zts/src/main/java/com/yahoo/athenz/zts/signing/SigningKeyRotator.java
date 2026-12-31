/*
 *  Copyright The Athenz Authors
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package com.yahoo.athenz.zts.signing;

import com.yahoo.athenz.auth.ServerPrivateKey;
import com.yahoo.athenz.common.metrics.Metric;
import com.yahoo.athenz.zms.PublicKeyEntry;
import com.yahoo.athenz.zts.ZTSConsts;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Closeable;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Switches the ZTS EC and RSA signing keys at runtime to the key ids named by
 * dynamic configuration. A key is activated only when the private key store returns
 * it by that id and sys.auth.zts publishes the same public key under that id.
 * On any failure the current key stays active and the check is retried later.
 * An unset key id selects the key ZTS started with.
 */
public final class SigningKeyRotator implements Closeable {

    private static final Logger LOGGER = LoggerFactory.getLogger(SigningKeyRotator.class);

    static final String METRIC_SIGNING_KEY_ACTIVATED = "zts_signing_key_activated";
    static final String METRIC_SIGNING_KEY_ACTIVATION_FAILED = "zts_signing_key_activation_failed";
    static final String METRIC_SIGNING_KEY_CHECK_FAILED = "zts_signing_key_check_failed";

    /**
     * Looks up a private key by algorithm and key id.
     */
    @FunctionalInterface
    public interface KeySource {
        /**
         * Return the private key with the given id.
         * @param algorithm key algorithm - RSA or EC
         * @param keyId key identifier
         * @return private key, null if not available
         */
        ServerPrivateKey getPrivateKey(String algorithm, String keyId);
    }

    private final ServerSigningKeys startupKeys;
    private final KeySource keySource;
    private final Predicate<PublicKeyEntry> publishedKeyCheck;
    private final Metric metric;
    private final Supplier<String> ecKeyId;
    private final Supplier<String> rsaKeyId;
    private final Consumer<ServerSigningKeys> activationListener;
    private final Map<String, ServerPrivateKey> loadedKeys = new HashMap<>();
    private ServerSigningKeys currentKeys;
    private ScheduledExecutorService scheduler;

    /**
     * Create a rotator starting with the given keys.
     * @param startupKeys keys loaded at startup, also the active keys initially
     * @param keySource private key lookup by algorithm and key id
     * @param publishedKeyCheck returns true if sys.auth.zts publishes the given public key under its id
     * @param metric metric object
     * @param ecKeyId configured EC signing key id, null or empty for the startup key
     * @param rsaKeyId configured RSA signing key id, null or empty for the startup key
     * @param activationListener called with the new keys after every switch
     */
    public SigningKeyRotator(final ServerSigningKeys startupKeys, final KeySource keySource,
            final Predicate<PublicKeyEntry> publishedKeyCheck, final Metric metric, final Supplier<String> ecKeyId,
            final Supplier<String> rsaKeyId, final Consumer<ServerSigningKeys> activationListener) {
        this.startupKeys = startupKeys;
        this.currentKeys = startupKeys;
        this.keySource = keySource;
        this.publishedKeyCheck = publishedKeyCheck;
        this.metric = metric;
        this.ecKeyId = ecKeyId;
        this.rsaKeyId = rsaKeyId;
        this.activationListener = activationListener;
    }

    /**
     * Return the active signing keys.
     * @return active keys
     */
    public synchronized ServerSigningKeys getSigningKeys() {
        return currentKeys;
    }

    /**
     * Run the activation check periodically on a daemon thread.
     * @param intervalSeconds delay between checks
     */
    public synchronized void start(long intervalSeconds) {
        scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            final Thread thread = new Thread(runnable, "zts-signing-key-rotator");
            thread.setDaemon(true);
            return thread;
        });
        scheduler.scheduleWithFixedDelay(this::runCheck, intervalSeconds, intervalSeconds, TimeUnit.SECONDS);
    }

    @Override
    public synchronized void close() {
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }

    void runCheck() {

        // the scheduler stops running the check if anything escapes, so we catch
        // everything and count it to make sure the failure can be alerted on

        try {
            checkSigningKeys();
        } catch (Throwable ex) {
            LOGGER.error("ZTS signing key check failed", ex);
            metric.increment(METRIC_SIGNING_KEY_CHECK_FAILED);
        }
    }

    /**
     * Verify that ZTS doesn't start serving with a retired startup key: for each algorithm
     * with a configured key id that is still on its startup key (the configured key could not
     * be activated, or the configured id is the startup key's own id), the startup key must be
     * published in sys.auth.zts with the same key.
     * @throws IllegalStateException if such a startup key is not published
     */
    public synchronized void verifyStartupKeys() {
        verifyStartupKey(ZTSConsts.EC, startupKeys.ecKey(), currentKeys.ecKey(), ecKeyId.get());
        verifyStartupKey(ZTSConsts.RSA, startupKeys.rsaKey(), currentKeys.rsaKey(), rsaKeyId.get());
    }

    void verifyStartupKey(final String algorithm, final ServerPrivateKey startupKey,
            final ServerPrivateKey currentKey, final String configuredKeyId) {

        // a replacement key only becomes active after passing the publication check, so
        // only the startup key needs verifying here - including when the configured id
        // is the startup key's own id, since that never goes through activation

        final String keyId = normalizeKeyId(configuredKeyId);
        if (startupKey == null || keyId == null || currentKey != startupKey) {
            return;
        }
        final PublicKeyEntry publicKey = ServerSigningKeys.publicKey(startupKey);
        if (publicKey == null || !publishedKeyCheck.test(publicKey)) {
            throw new IllegalStateException("ZTS " + algorithm + " signing key id " + keyId
                    + " is configured but ZTS would sign with the startup key id " + startupKey.getId()
                    + ", which is not published with the same key in sys.auth.zts");
        }
    }

    static String normalizeKeyId(final String configuredKeyId) {
        return configuredKeyId == null || configuredKeyId.isBlank() ? null : configuredKeyId.trim();
    }

    /**
     * Switch to the configured signing keys if they differ from the active ones and pass
     * all checks. Each algorithm is checked independently.
     * @return true if the active keys changed
     */
    public synchronized boolean checkSigningKeys() {

        final ServerPrivateKey ecKey = resolveKey(ZTSConsts.EC, startupKeys.ecKey(), currentKeys.ecKey(),
                ecKeyId.get());
        final ServerPrivateKey rsaKey = resolveKey(ZTSConsts.RSA, startupKeys.rsaKey(), currentKeys.rsaKey(),
                rsaKeyId.get());

        if (ecKey == currentKeys.ecKey() && rsaKey == currentKeys.rsaKey()) {
            return false;
        }

        // role tokens, zpe and sys.auth.zts look up keys by id only

        if (ecKey != null && rsaKey != null && Objects.equals(ecKey.getId(), rsaKey.getId())) {
            LOGGER.error("ZTS signing keys must have distinct ids, ec and rsa key id: {}", ecKey.getId());
            metric.increment(METRIC_SIGNING_KEY_ACTIVATION_FAILED);
            return false;
        }

        // the keys only count as active once every consumer accepted them,
        // otherwise the same switch is retried on the next check

        final ServerSigningKeys newKeys = new ServerSigningKeys(rsaKey, ecKey, currentKeys.origKey());
        try {
            activationListener.accept(newKeys);
        } catch (RuntimeException ex) {
            LOGGER.error("Unable to activate ZTS signing keys ec={} rsa={}, keeping current keys", keyId(ecKey),
                    keyId(rsaKey), ex);
            metric.increment(METRIC_SIGNING_KEY_ACTIVATION_FAILED);
            return false;
        }
        LOGGER.info("ZTS signing keys activated: ec={} rsa={}, previous: ec={} rsa={}", keyId(ecKey),
                keyId(rsaKey), keyId(currentKeys.ecKey()), keyId(currentKeys.rsaKey()));
        currentKeys = newKeys;
        loadedKeys.clear();
        metric.increment(METRIC_SIGNING_KEY_ACTIVATED);
        return true;
    }

    ServerPrivateKey resolveKey(final String algorithm, final ServerPrivateKey startupKey,
            final ServerPrivateKey currentKey, final String configuredKeyId) {

        final String keyId = normalizeKeyId(configuredKeyId);

        // only algorithms ZTS started with can be rotated

        if (startupKey == null) {
            if (keyId != null) {
                activationFailed(algorithm, keyId, "no " + algorithm + " key was loaded at startup");
            }
            return currentKey;
        }

        // without a startup key id there is no way to verify or switch back to the startup key

        if (startupKey.getId() == null) {
            if (keyId != null) {
                activationFailed(algorithm, keyId, "the " + algorithm + " key loaded at startup has no key id");
            }
            return currentKey;
        }

        final String targetKeyId = keyId == null ? startupKey.getId() : keyId;
        if (Objects.equals(targetKeyId, currentKey.getId())) {
            return currentKey;
        }

        final ServerPrivateKey candidate = Objects.equals(targetKeyId, startupKey.getId()) ?
                startupKey : loadKey(algorithm, targetKeyId);
        if (candidate == null) {
            return currentKey;
        }

        final PublicKeyEntry publicKey = ServerSigningKeys.publicKey(candidate);
        if (publicKey == null) {

            // a key that can't produce a public key is never reused, so a key
            // repaired in the store under the same id is loaded on the next check

            loadedKeys.remove(algorithm, candidate);
            activationFailed(algorithm, targetKeyId, "unable to extract the public key");
            return currentKey;
        }
        if (!publishedKeyCheck.test(publicKey)) {
            activationFailed(algorithm, targetKeyId, "public key not published with the same id in sys.auth.zts");
            return currentKey;
        }
        return candidate;
    }

    ServerPrivateKey loadKey(final String algorithm, final String keyId) {

        final ServerPrivateKey cachedKey = loadedKeys.get(algorithm);
        if (cachedKey != null && keyId.equals(cachedKey.getId())) {
            return cachedKey;
        }

        final ServerPrivateKey privateKey;
        try {
            privateKey = keySource.getPrivateKey(algorithm, keyId);
        } catch (Exception ex) {
            activationFailed(algorithm, keyId, "private key store error: " + ex.getMessage());
            return null;
        }
        if (privateKey == null) {
            activationFailed(algorithm, keyId, "private key not found in the private key store");
            return null;
        }
        if (!keyId.equals(privateKey.getId())) {
            activationFailed(algorithm, keyId, "private key store returned key id " + privateKey.getId());
            return null;
        }
        if (!isAlgorithmFamily(algorithm, privateKey)) {
            activationFailed(algorithm, keyId, "private key store returned a " + privateKey.getAlgorithm() + " key");
            return null;
        }
        loadedKeys.put(algorithm, privateKey);
        return privateKey;
    }

    static boolean isAlgorithmFamily(final String algorithm, final ServerPrivateKey privateKey) {
        final String prefix = ZTSConsts.EC.equals(algorithm) ? "ES" : "RS";
        return privateKey.getAlgorithm().startsWith(prefix);
    }

    void activationFailed(final String algorithm, final String keyId, final String reason) {
        LOGGER.error("Unable to activate ZTS {} signing key id: {}, keeping current key: {}", algorithm, keyId, reason);
        metric.increment(METRIC_SIGNING_KEY_ACTIVATION_FAILED);
    }

    static String keyId(final ServerPrivateKey privateKey) {
        return privateKey == null ? null : privateKey.getId();
    }
}
