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

import com.yahoo.athenz.crypki.kms.KmsClient;

import java.security.PublicKey;

/**
 * Access to the SSH CA keys. Unlike the X.509 signers there is no CA
 * certificate: the SSH CA is just the public key. Key ids are the backend
 * identifiers from the SSH key map (KMS key name or HSM label).
 */
public interface SSHKeyClient {

    PublicKey getPublicKey(String keyId);

    /**
     * JCA signature algorithm of the key, for example {@code SHA384withECDSA},
     * if the backend binds a key to one. Otherwise null, in which case it is
     * derived from the public key.
     */
    default String getSigningAlgorithm(String keyId) {
        return null;
    }

    byte[] sign(String keyId, byte[] data, String signingAlgorithm);

    static SSHKeyClient fromKms(KmsClient kmsClient) {
        return new SSHKeyClient() {
            @Override
            public PublicKey getPublicKey(String keyId) {
                return kmsClient.getPublicKey(keyId);
            }

            @Override
            public String getSigningAlgorithm(String keyId) {
                return kmsClient.getSigningAlgorithm(keyId);
            }

            @Override
            public byte[] sign(String keyId, byte[] data, String signingAlgorithm) {
                return kmsClient.sign(keyId, data, signingAlgorithm);
            }
        };
    }
}
