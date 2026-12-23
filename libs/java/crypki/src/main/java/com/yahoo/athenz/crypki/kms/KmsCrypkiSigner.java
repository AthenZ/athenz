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

import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.crypki.CrypkiConsts;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.CrypkiSigner;
import com.yahoo.athenz.crypki.X509SignRequest;
import com.yahoo.athenz.crypki.x509.X509CertificateMinter;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-process X.509 minting that asks a {@link KmsClient} to produce the
 * signature. AWS KMS and GCP KMS plug in by implementing {@link KmsClient}.
 */
public class KmsCrypkiSigner implements CrypkiSigner {

    private final KmsClient kmsClient;
    private final String defaultKeyId;
    private final Set<String> verifiedKeys = ConcurrentHashMap.newKeySet();
    private final X509CertificateMinter minter;
    private final int maxCertExpiryTimeMins;

    public KmsCrypkiSigner(KmsClient kmsClient) {
        this(kmsClient, System.getProperty(CrypkiConsts.PROP_KMS_KEY_ID, CrypkiConsts.DEFAULT_KEY_ID),
                CrypkiConsts.DEFAULT_MAX_CERT_EXPIRY_TIME_MINS);
    }

    public KmsCrypkiSigner(KmsClient kmsClient, String defaultKeyId, int maxCertExpiryTimeMins) {
        this.kmsClient = kmsClient;
        this.defaultKeyId = defaultKeyId;
        this.maxCertExpiryTimeMins = maxCertExpiryTimeMins;
        this.minter = new X509CertificateMinter(Math.multiplyExact(maxCertExpiryTimeMins, 60));
    }

    @Override
    public String sign(X509SignRequest request) {
        try {
            String keyId = resolveKeyId(request.getKeyId());
            X509Certificate caCertificate = kmsClient.getCaCertificate(keyId);
            verifyCaMatchesKey(keyId, caCertificate);
            return minter.sign(new KmsContentSigner(kmsClient, keyId, resolveSigningAlgorithm(keyId)),
                    caCertificate, request);
        } catch (CrypkiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            // cloud SDK failures (IAM denial, transport errors) must surface as
            // CrypkiException so ZTS can translate them
            throw new CrypkiException("KMS signing failed: " + ex.getMessage(), ex);
        }
    }

    /**
     * Refuses to sign when the CA certificate configured for this signer key id
     * does not carry the KMS key's public key; the leaf certificates would
     * otherwise be minted and then fail verification everywhere. Checked on
     * first use of each key id; a mismatch is not cached, so it keeps failing.
     */
    void verifyCaMatchesKey(String keyId, X509Certificate caCertificate) {
        if (verifiedKeys.contains(keyId)) {
            return;
        }
        PublicKey kmsKey = kmsClient.getPublicKey(keyId);
        if (kmsKey == null || caCertificate == null
                || !Arrays.equals(kmsKey.getEncoded(), caCertificate.getPublicKey().getEncoded())) {
            throw new CrypkiException("CA certificate for signer key id " + keyId
                    + " does not match the KMS key");
        }
        verifiedKeys.add(keyId);
    }

    @Override
    public String getCACertificate(String keyId) {
        try {
            return Crypto.convertToPEMFormat(kmsClient.getCaCertificate(resolveKeyId(keyId)));
        } catch (CrypkiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new CrypkiException("KMS CA certificate lookup failed: " + ex.getMessage(), ex);
        }
    }

    /**
     * The requested id is honored as is, including the HTTP Crypki default
     * {@code x509-key}, so the backend's {@code ca_cert_map_path} can map it
     * to a KMS key and CA. Only an empty id is replaced by the configured
     * {@code athenz.crypki.kms.key_id}. Unmapped {@code x509-key} requests
     * fall back to that same key inside the backend's key resolution.
     */
    public String resolveKeyId(String requested) {
        return requested == null || requested.isEmpty() ? defaultKeyId : requested;
    }

    /**
     * Always derived from the KMS key itself, so the algorithm declared in
     * the certificate and used for the signature cannot disagree with the
     * key. Fails rather than guessing when the backend cannot tell.
     */
    public String resolveSigningAlgorithm(String keyId) {
        String algorithm = kmsClient.getSigningAlgorithm(keyId);
        if (algorithm == null || algorithm.isEmpty()) {
            throw new CrypkiException("Unable to determine signing algorithm for KMS key " + keyId);
        }
        return algorithm;
    }

    @Override
    public int getMaxCertExpiryTimeMins() {
        return maxCertExpiryTimeMins;
    }

    static final class KmsContentSigner implements ContentSigner {
        private final ByteArrayOutputStream stream = new ByteArrayOutputStream();
        private final KmsClient kmsClient;
        private final String keyId;
        private final String signingAlgorithm;

        KmsContentSigner(KmsClient kmsClient, String keyId, String signingAlgorithm) {
            this.kmsClient = kmsClient;
            this.keyId = keyId;
            this.signingAlgorithm = signingAlgorithm;
        }

        @Override
        public AlgorithmIdentifier getAlgorithmIdentifier() {
            return new DefaultSignatureAlgorithmIdentifierFinder().find(signingAlgorithm);
        }

        @Override
        public OutputStream getOutputStream() {
            return stream;
        }

        @Override
        public byte[] getSignature() {
            return kmsClient.sign(keyId, stream.toByteArray(), signingAlgorithm);
        }
    }
}
