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
import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.common.metrics.Metric;
import com.yahoo.athenz.zms.PublicKeyEntry;
import com.yahoo.athenz.zts.ZTSConsts;
import org.mockito.Mockito;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.testng.Assert.*;

public class SigningKeyRotatorTest {

    private ServerPrivateKey ecStartup;
    private ServerPrivateKey rsaStartup;
    private ServerPrivateKey ecNew;
    private ServerPrivateKey rsaNew;

    private Map<String, ServerPrivateKey> storeKeys;
    private Set<String> publishedKeys;
    private AtomicInteger storeLookups;
    private AtomicReference<String> ecKeyId;
    private AtomicReference<String> rsaKeyId;
    private List<ServerSigningKeys> activations;
    private AtomicBoolean failActivation;
    private CountingMetric metric;

    static final class CountingMetric implements Metric {
        final Map<String, Integer> counts = new HashMap<>();

        int count(String metric) {
            return counts.getOrDefault(metric, 0);
        }

        @Override
        public synchronized void increment(String metric) {
            counts.merge(metric, 1, Integer::sum);
        }

        @Override
        public void increment(String metric, String requestDomainName) {
        }

        @Override
        public void increment(String metric, String requestDomainName, int count) {
        }

        @Override
        public Object startTiming(String metric, String requestDomainName) {
            return null;
        }

        @Override
        public void stopTiming(Object timerMetric) {
        }

        @Override
        public void flush() {
        }

        @Override
        public void quit() {
        }
    }

    private static ServerPrivateKey ecKey(final String id) throws Exception {
        return new ServerPrivateKey(Crypto.generateECPrivateKey("prime256v1"), id);
    }

    private static ServerPrivateKey rsaKey(final String id) throws Exception {
        return new ServerPrivateKey(Crypto.generateRSAPrivateKey(2048), id);
    }

    private static ServerPrivateKey withId(final ServerPrivateKey key, final String id) {
        return new ServerPrivateKey(key.getKey(), id);
    }

    private static String publishedEntry(final PublicKeyEntry publicKey) {
        return publicKey.getId() + "/" + publicKey.getKey();
    }

    private void publish(final ServerPrivateKey key) {
        publishedKeys.add(publishedEntry(ServerSigningKeys.publicKey(key)));
    }

    private void addToStore(final String algorithm, final ServerPrivateKey key) {
        storeKeys.put(algorithm + "/" + key.getId(), key);
    }

    private SigningKeyRotator rotator(final ServerSigningKeys startupKeys) {
        return new SigningKeyRotator(startupKeys,
                (algorithm, keyId) -> {
                    storeLookups.incrementAndGet();
                    return storeKeys.get(algorithm + "/" + keyId);
                },
                publicKey -> publishedKeys.contains(publishedEntry(publicKey)),
                metric, ecKeyId::get, rsaKeyId::get, keys -> {
                    if (failActivation.get()) {
                        throw new IllegalArgumentException("consumer rejected key");
                    }
                    activations.add(keys);
                });
    }

    private SigningKeyRotator rotator() {
        return rotator(new ServerSigningKeys(rsaStartup, ecStartup, null));
    }

    @BeforeClass
    public void setupKeys() throws Exception {
        ecStartup = ecKey("ec-0");
        rsaStartup = rsaKey("rsa-0");
        ecNew = ecKey("ec-1");
        rsaNew = rsaKey("rsa-1");
    }

    @BeforeMethod
    public void setup() {
        storeKeys = new HashMap<>();
        publishedKeys = new HashSet<>();
        storeLookups = new AtomicInteger();
        ecKeyId = new AtomicReference<>();
        rsaKeyId = new AtomicReference<>();
        activations = new ArrayList<>();
        failActivation = new AtomicBoolean(false);
        metric = new CountingMetric();
        publish(ecStartup);
        publish(rsaStartup);
    }

    @Test
    public void testNoConfiguredKeyIds() {
        SigningKeyRotator rotator = rotator();
        ServerSigningKeys startupKeys = rotator.getSigningKeys();

        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys(), startupKeys);
        assertTrue(activations.isEmpty());
        assertEquals(storeLookups.get(), 0);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 0);
    }

    @Test
    public void testConfiguredStartupKeyIds() {
        ecKeyId.set("ec-0");
        rsaKeyId.set("rsa-0");
        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());
        assertEquals(storeLookups.get(), 0);
    }

    @Test
    public void testActivateEcAndRsaKeys() {
        addToStore(ZTSConsts.EC, ecNew);
        addToStore(ZTSConsts.RSA, rsaNew);
        publish(ecNew);
        publish(rsaNew);
        ecKeyId.set("ec-1");
        rsaKeyId.set("rsa-1");

        SigningKeyRotator rotator = rotator();
        assertTrue(rotator.checkSigningKeys());

        ServerSigningKeys keys = rotator.getSigningKeys();
        assertSame(keys.ecKey(), ecNew);
        assertSame(keys.rsaKey(), rsaNew);
        assertNull(keys.origKey());
        assertEquals(activations, List.of(keys));
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATED), 1);

        // no further changes once the configured keys are active

        assertFalse(rotator.checkSigningKeys());
        assertEquals(activations.size(), 1);
        assertEquals(storeLookups.get(), 2);
    }

    @Test
    public void testActivateOnlyOneAlgorithm() {
        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        ecKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator();
        assertTrue(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);
        assertSame(rotator.getSigningKeys().rsaKey(), rsaStartup);
    }

    @Test
    public void testConfiguredKeyIdTrimmedAndBlankIgnored() {
        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        ecKeyId.set(" ec-1 ");
        rsaKeyId.set("  ");

        SigningKeyRotator rotator = rotator();
        assertTrue(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);
        assertSame(rotator.getSigningKeys().rsaKey(), rsaStartup);
    }

    @Test
    public void testKeyNotPublishedRetried() {
        addToStore(ZTSConsts.EC, ecNew);
        ecKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);

        // once published the key is activated without another store lookup

        publish(ecNew);
        assertTrue(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);
        assertEquals(storeLookups.get(), 1);
    }

    @Test
    public void testDifferentKeyPublishedUnderKeyId() throws Exception {
        addToStore(ZTSConsts.EC, ecNew);
        publish(withId(ecKey("unused"), "ec-1"));
        ecKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);
    }

    @Test
    public void testPublicKeyNotExtractable() {
        PrivateKey privateKey = Mockito.mock(PrivateKey.class);
        Mockito.when(privateKey.getAlgorithm()).thenReturn("EC");
        addToStore(ZTSConsts.EC, new ServerPrivateKey(privateKey, "ec-1"));
        ecKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);

        // the faulty key is not cached so the repaired key is loaded from the store

        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        assertTrue(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);
        assertEquals(storeLookups.get(), 2);
    }

    @Test
    public void testKeyNotInStoreRetried() {
        publish(ecNew);
        ecKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);

        addToStore(ZTSConsts.EC, ecNew);
        assertTrue(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);
    }

    @Test
    public void testKeyStoreException() {
        ecKeyId.set("ec-1");
        SigningKeyRotator rotator = new SigningKeyRotator(new ServerSigningKeys(rsaStartup, ecStartup, null),
                (algorithm, keyId) -> {
                    throw new IllegalStateException("store unavailable");
                },
                publicKey -> true, metric, ecKeyId::get, rsaKeyId::get, activations::add);

        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);
    }

    @Test
    public void testKeyStoreReturnsDifferentKeyId() {
        storeKeys.put(ZTSConsts.EC + "/ec-1", ecNew);
        storeKeys.put(ZTSConsts.EC + "/ec-2", ecNew);
        publish(ecNew);
        ecKeyId.set("ec-2");

        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);
    }

    @Test
    public void testKeyStoreReturnsWrongAlgorithm() {
        storeKeys.put(ZTSConsts.EC + "/rsa-1", rsaNew);
        storeKeys.put(ZTSConsts.RSA + "/ec-1", ecNew);
        publish(rsaNew);
        publish(ecNew);
        ecKeyId.set("rsa-1");
        rsaKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertSame(rotator.getSigningKeys().rsaKey(), rsaStartup);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 2);
    }

    @Test
    public void testDuplicateKeyIdsRejected() {
        ServerPrivateKey ecShared = withId(ecNew, "shared");
        ServerPrivateKey rsaShared = withId(rsaNew, "shared");
        addToStore(ZTSConsts.EC, ecShared);
        addToStore(ZTSConsts.RSA, rsaShared);
        publish(ecShared);
        publish(rsaShared);
        ecKeyId.set("shared");
        rsaKeyId.set("shared");

        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertSame(rotator.getSigningKeys().rsaKey(), rsaStartup);
        assertTrue(activations.isEmpty());
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);
    }

    @Test
    public void testRevertToStartupKey() {
        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        ecKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator();
        assertTrue(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);

        // unsetting the key id switches back to the startup key

        ecKeyId.set(null);
        assertTrue(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertEquals(storeLookups.get(), 1);
    }

    @Test
    public void testRevertToRetiredStartupKey() {
        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        ecKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator();
        assertTrue(rotator.checkSigningKeys());

        // the startup key was removed from sys.auth.zts so we keep the current key

        publishedKeys.remove(publishedEntry(ServerSigningKeys.publicKey(ecStartup)));
        ecKeyId.set("ec-0");
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);
    }

    @Test
    public void testAlgorithmWithoutStartupKey() {
        addToStore(ZTSConsts.RSA, rsaNew);
        publish(rsaNew);
        rsaKeyId.set("rsa-1");

        SigningKeyRotator rotator = rotator(new ServerSigningKeys(null, ecStartup, null));
        assertFalse(rotator.checkSigningKeys());
        assertNull(rotator.getSigningKeys().rsaKey());
        assertEquals(storeLookups.get(), 0);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);
    }

    @Test
    public void testOriginalKeyRetained() throws Exception {
        ServerPrivateKey origKey = rsaKey("orig-0");
        ecKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator(new ServerSigningKeys(null, null, origKey));
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().origKey(), origKey);
    }

    @Test
    public void testActivatedKeyKeepsOriginalKeySlot() {
        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        ecKeyId.set("ec-1");

        SigningKeyRotator rotator = rotator(new ServerSigningKeys(null, ecStartup, null));
        assertTrue(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);
        assertNull(rotator.getSigningKeys().rsaKey());
    }

    @Test
    public void testStartupKeyWithoutId() {
        ServerPrivateKey noIdKey = withId(ecStartup, null);
        SigningKeyRotator rotator = rotator(new ServerSigningKeys(null, noIdKey, null));
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), noIdKey);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 0);

        // without a startup key id the algorithm can't be rotated

        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        ecKeyId.set("ec-1");
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), noIdKey);
        assertEquals(storeLookups.get(), 0);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);
    }

    @Test
    public void testActivationListenerFailureRetried() {
        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        ecKeyId.set("ec-1");
        failActivation.set(true);

        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertTrue(activations.isEmpty());
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATION_FAILED), 1);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATED), 0);

        // the same switch is retried, reusing the key already loaded from the store

        failActivation.set(false);
        assertTrue(rotator.checkSigningKeys());
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);
        assertEquals(activations.size(), 1);
        assertEquals(storeLookups.get(), 1);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_ACTIVATED), 1);
    }

    @Test
    public void testRunCheckHandlesExceptions() {
        SigningKeyRotator rotator = new SigningKeyRotator(new ServerSigningKeys(rsaStartup, ecStartup, null),
                (algorithm, keyId) -> null, publicKey -> true, metric,
                () -> {
                    throw new IllegalStateException("config failure");
                },
                rsaKeyId::get, activations::add);
        rotator.runCheck();
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_CHECK_FAILED), 1);
    }

    @Test
    public void testRunCheckHandlesErrors() {
        SigningKeyRotator rotator = new SigningKeyRotator(new ServerSigningKeys(rsaStartup, ecStartup, null),
                (algorithm, keyId) -> {
                    throw new OutOfMemoryError("simulated");
                },
                publicKey -> true, metric, () -> "ec-1", rsaKeyId::get, activations::add);
        rotator.runCheck();
        assertSame(rotator.getSigningKeys().ecKey(), ecStartup);
        assertEquals(metric.count(SigningKeyRotator.METRIC_SIGNING_KEY_CHECK_FAILED), 1);
    }

    @Test
    public void testVerifyStartupKeysNothingConfigured() {
        publishedKeys.clear();
        SigningKeyRotator rotator = rotator();
        rotator.checkSigningKeys();

        // without configured key ids the startup keys are used as before, even if retired

        rotator.verifyStartupKeys();
    }

    @Test
    public void testVerifyStartupKeysConfiguredKeyActive() {
        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        publishedKeys.remove(publishedEntry(ServerSigningKeys.publicKey(ecStartup)));
        ecKeyId.set("ec-1");
        rsaKeyId.set("rsa-0");

        SigningKeyRotator rotator = rotator();
        assertTrue(rotator.checkSigningKeys());
        rotator.verifyStartupKeys();
    }

    @Test
    public void testVerifyStartupKeysNotActivatedStartupKeyPublished() {
        ecKeyId.set("ec-1");
        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());

        // the configured key is missing but the startup key is still published

        rotator.verifyStartupKeys();
    }

    @Test
    public void testVerifyStartupKeysNotActivatedStartupKeyRetired() {
        ecKeyId.set("ec-1");
        publishedKeys.remove(publishedEntry(ServerSigningKeys.publicKey(ecStartup)));
        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());

        IllegalStateException ex = expectThrows(IllegalStateException.class, rotator::verifyStartupKeys);
        assertTrue(ex.getMessage().contains("ec-1"));
        assertTrue(ex.getMessage().contains("ec-0"));
    }

    @Test
    public void testVerifyStartupKeysConfiguredStartupKeyId() {
        ecKeyId.set("ec-0");
        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());

        // configuring the startup key's own id still requires it to be published

        rotator.verifyStartupKeys();
        publishedKeys.remove(publishedEntry(ServerSigningKeys.publicKey(ecStartup)));
        IllegalStateException ex = expectThrows(IllegalStateException.class, rotator::verifyStartupKeys);
        assertTrue(ex.getMessage().contains("ec-0"));
    }

    @Test
    public void testVerifyStartupKeysConfiguredStartupKeyIdDifferentKey() throws Exception {
        ecKeyId.set("ec-0");
        publishedKeys.remove(publishedEntry(ServerSigningKeys.publicKey(ecStartup)));
        publish(withId(ecKey("unused"), "ec-0"));
        SigningKeyRotator rotator = rotator();
        assertFalse(rotator.checkSigningKeys());

        // a different key published under the startup key's id doesn't count

        assertThrows(IllegalStateException.class, rotator::verifyStartupKeys);
    }

    @Test
    public void testVerifyStartupKeysStartupKeyWithoutId() {
        ecKeyId.set("ec-1");
        SigningKeyRotator rotator = rotator(new ServerSigningKeys(rsaStartup, withId(ecStartup, null), null));
        assertFalse(rotator.checkSigningKeys());
        assertThrows(IllegalStateException.class, rotator::verifyStartupKeys);
    }

    @Test
    public void testVerifyStartupKeysAlgorithmWithoutStartupKey() {
        rsaKeyId.set("rsa-1");
        SigningKeyRotator rotator = rotator(new ServerSigningKeys(null, ecStartup, null));
        assertFalse(rotator.checkSigningKeys());
        rotator.verifyStartupKeys();
    }

    @Test
    public void testNormalizeKeyId() {
        assertNull(SigningKeyRotator.normalizeKeyId(null));
        assertNull(SigningKeyRotator.normalizeKeyId("  "));
        assertEquals(SigningKeyRotator.normalizeKeyId(" ec-1 "), "ec-1");
    }

    @Test
    public void testStartAndClose() throws Exception {
        addToStore(ZTSConsts.EC, ecNew);
        publish(ecNew);
        ecKeyId.set("ec-1");

        CountDownLatch activated = new CountDownLatch(1);
        SigningKeyRotator rotator = new SigningKeyRotator(new ServerSigningKeys(rsaStartup, ecStartup, null),
                (algorithm, keyId) -> storeKeys.get(algorithm + "/" + keyId),
                publicKey -> publishedKeys.contains(publishedEntry(publicKey)),
                metric, ecKeyId::get, rsaKeyId::get, keys -> activated.countDown());
        rotator.start(1);
        assertTrue(activated.await(10, TimeUnit.SECONDS));
        assertSame(rotator.getSigningKeys().ecKey(), ecNew);
        rotator.close();
    }

    @Test
    public void testCloseWithoutStart() {
        rotator().close();
    }

    @Test
    public void testIsAlgorithmFamily() {
        assertTrue(SigningKeyRotator.isAlgorithmFamily(ZTSConsts.EC, ecNew));
        assertFalse(SigningKeyRotator.isAlgorithmFamily(ZTSConsts.EC, rsaNew));
        assertTrue(SigningKeyRotator.isAlgorithmFamily(ZTSConsts.RSA, rsaNew));
        assertFalse(SigningKeyRotator.isAlgorithmFamily(ZTSConsts.RSA, ecNew));
    }

    @Test
    public void testKeyId() {
        assertNull(SigningKeyRotator.keyId(null));
        assertEquals(SigningKeyRotator.keyId(ecNew), "ec-1");
    }
}
