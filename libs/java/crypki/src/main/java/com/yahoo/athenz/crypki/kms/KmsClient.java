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
package com.yahoo.athenz.crypki.kms;

import java.security.PublicKey;
import java.security.cert.X509Certificate;

/**
 * Cloud KMS operations used by {@link com.yahoo.athenz.crypki.kms.KmsCrypkiSigner}.
 * AWS and GCP implementations live in server-aws-common / server-gcp-common.
 */
public interface KmsClient {

    byte[] sign(String keyId, byte[] data, String signingAlgorithm);

    PublicKey getPublicKey(String keyId);

    X509Certificate getCaCertificate(String keyId);

    /**
     * JCA signature algorithm (for example {@code SHA256withECDSA}) that
     * matches the KMS key behind this signer key id. Implementations must
     * throw {@link com.yahoo.athenz.crypki.CrypkiException} for a key they
     * cannot sign certificates with.
     */
    String getSigningAlgorithm(String keyId);
}
