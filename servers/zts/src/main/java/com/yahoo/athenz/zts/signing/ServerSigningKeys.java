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
import com.yahoo.athenz.zms.PublicKeyEntry;
import com.yahoo.athenz.zts.token.TokenIssuancePolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

/**
 * Immutable snapshot of the private keys ZTS signs with. The original key is only
 * set when neither an RSA nor an EC key is configured.
 * @param rsaKey RSA signing key, may be null
 * @param ecKey EC signing key, may be null
 * @param origKey algorithm-less signing key, may be null
 */
public record ServerSigningKeys(ServerPrivateKey rsaKey, ServerPrivateKey ecKey, ServerPrivateKey origKey) {

    private static final Logger LOGGER = LoggerFactory.getLogger(ServerSigningKeys.class);

    /**
     * Return the key for the given preferred key type, falling back to the other algorithm.
     * @param keyType preferred key type - RSA or EC
     * @return signing key
     */
    public ServerPrivateKey getServerPrivateKey(final String keyType) {
        return TokenIssuancePolicy.getServerPrivateKey(keyType, rsaKey, ecKey, origKey);
    }

    /**
     * Return the key for the requested token key type, falling back to the server default.
     * @param keyType requested key type - RSA, EC or empty for the server default
     * @param keyAlgoForJsonWebObjects server default key type for json web objects
     * @return signing key
     */
    public ServerPrivateKey getSignPrivateKey(final String keyType, final String keyAlgoForJsonWebObjects) {
        return TokenIssuancePolicy.getSignPrivateKey(keyType, keyAlgoForJsonWebObjects, rsaKey, ecKey, origKey);
    }

    /**
     * Return the configured keys in EC, RSA, original order.
     * @return non-null keys
     */
    public List<ServerPrivateKey> keys() {
        return Stream.of(ecKey, rsaKey, origKey).filter(Objects::nonNull).toList();
    }

    /**
     * Return the distinct JWS algorithms of the configured keys in EC, RSA, original order.
     * @return algorithm names
     */
    public List<String> algorithms() {
        return keys().stream().map(ServerPrivateKey::getAlgorithm).distinct().toList();
    }

    /**
     * Return the public keys of the configured keys that have a key id.
     * @return public key entries with ybase64 encoded PEM keys
     */
    public List<PublicKeyEntry> publicKeys() {
        final List<PublicKeyEntry> publicKeys = new ArrayList<>();
        for (ServerPrivateKey privateKey : keys()) {
            final PublicKeyEntry publicKey = publicKey(privateKey);
            if (publicKey != null) {
                publicKeys.add(publicKey);
            }
        }
        return publicKeys;
    }

    /**
     * Derive the public key entry of the given signing key.
     * @param privateKey signing key
     * @return public key entry with ybase64 encoded PEM key, null if the key or its id
     *         is missing or the public key can't be extracted
     */
    public static PublicKeyEntry publicKey(final ServerPrivateKey privateKey) {
        if (privateKey == null || privateKey.getId() == null) {
            return null;
        }
        try {
            final PublicKey publicKey = Crypto.extractPublicKey(privateKey.getKey());
            return new PublicKeyEntry().setId(privateKey.getId())
                    .setKey(Crypto.ybase64EncodeString(Crypto.convertToPEMFormat(publicKey)));
        } catch (Exception ex) {
            LOGGER.error("Unable to extract public key for signing key id: {}", privateKey.getId(), ex);
            return null;
        }
    }
}
