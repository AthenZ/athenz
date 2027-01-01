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

import com.yahoo.athenz.crypki.CrypkiException;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Map;

/**
 * An SSH CA key: its SSH encoding and signature algorithm, with the signing
 * operation delegated to the {@link SSHKeyClient}.
 */
final class SSHCaKey {

    private static final Map<ASN1ObjectIdentifier, String> CURVES = Map.of(
            SECObjectIdentifiers.secp256r1, "nistp256",
            SECObjectIdentifiers.secp384r1, "nistp384",
            SECObjectIdentifiers.secp521r1, "nistp521");

    // JCA algorithm the SSH protocol requires for each EC curve (RFC 5656)
    private static final Map<String, String> EC_ALGORITHMS = Map.of(
            "nistp256", "SHA256withECDSA",
            "nistp384", "SHA384withECDSA",
            "nistp521", "SHA512withECDSA");

    private static final Map<String, String> RSA_SIGNATURE_TYPES = Map.of(
            "SHA256withRSA", "rsa-sha2-256",
            "SHA512withRSA", "rsa-sha2-512");

    private final SSHKeyClient client;
    private final String keyId;
    private final PublicKey publicKey;
    private final String keyType;
    private final String signatureType;
    private final String algorithm;
    private final byte[] blob;

    private SSHCaKey(SSHKeyClient client, String keyId, PublicKey publicKey, String keyType,
            String signatureType, String algorithm, byte[] blob) {
        this.client = client;
        this.keyId = keyId;
        this.publicKey = publicKey;
        this.keyType = keyType;
        this.signatureType = signatureType;
        this.algorithm = algorithm;
        this.blob = blob;
    }

    static SSHCaKey load(SSHKeyClient client, String keyId) {
        try {
            final byte[] encoded = client.getPublicKey(keyId).getEncoded();
            final String keyAlgorithm = client.getSigningAlgorithm(keyId);
            final SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(encoded);

            if (PKCSObjectIdentifiers.rsaEncryption.equals(info.getAlgorithm().getAlgorithm())) {
                final String algorithm = keyAlgorithm == null ? "SHA256withRSA" : keyAlgorithm;
                final String signatureType = RSA_SIGNATURE_TYPES.get(algorithm);
                if (signatureType == null) {
                    throw new CrypkiException("SSH CA key " + keyId + " has unsupported algorithm " + algorithm);
                }
                RSAPublicKey rsa = RSAPublicKey.getInstance(info.parsePublicKey());
                byte[] blob = new SSHWriter().string("ssh-rsa").mpint(rsa.getPublicExponent())
                        .mpint(rsa.getModulus()).toByteArray();
                return new SSHCaKey(client, keyId, publicKey("RSA", encoded), "ssh-rsa", signatureType,
                        algorithm, blob);
            }

            final ASN1Encodable parameters = info.getAlgorithm().getParameters();
            final String curve = parameters instanceof ASN1ObjectIdentifier
                    ? CURVES.get((ASN1ObjectIdentifier) parameters) : null;
            if (curve == null) {
                throw new CrypkiException("SSH CA key " + keyId + " has unsupported type");
            }
            final String algorithm = EC_ALGORITHMS.get(curve);
            if (keyAlgorithm != null && !keyAlgorithm.equals(algorithm)) {
                throw new CrypkiException("SSH CA key " + keyId + " has unsupported algorithm " + keyAlgorithm);
            }
            final String keyType = "ecdsa-sha2-" + curve;
            byte[] blob = new SSHWriter().string(keyType).string(curve)
                    .string(info.getPublicKeyData().getBytes()).toByteArray();
            return new SSHCaKey(client, keyId, publicKey("EC", encoded), keyType, keyType, algorithm, blob);
        } catch (CrypkiException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new CrypkiException("Unable to load SSH CA key " + keyId + ": " + ex.getMessage(), ex);
        }
    }

    // re-created from the encoded form since HSM providers return their own
    // key classes which other providers cannot use to verify a signature
    private static PublicKey publicKey(String keyAlgorithm, byte[] encoded) throws Exception {
        return KeyFactory.getInstance(keyAlgorithm).generatePublic(new X509EncodedKeySpec(encoded));
    }

    byte[] getBlob() {
        return blob;
    }

    /**
     * Public key in the authorized_keys format, newline terminated.
     */
    String toAuthorizedKey() {
        return keyType + " " + Base64.getEncoder().encodeToString(blob) + "\n";
    }

    /**
     * Signs the data and returns the SSH signature blob. The signature is
     * verified before it is returned, so a key that no longer matches the
     * public key we hand out cannot produce unusable certificates.
     */
    byte[] sign(byte[] data) {
        try {
            final byte[] signature = client.sign(keyId, data, algorithm);
            Signature verifier = Signature.getInstance(algorithm);
            verifier.initVerify(publicKey);
            verifier.update(data);
            if (!verifier.verify(signature)) {
                throw new CrypkiException("Signature does not match SSH CA key " + keyId);
            }
            return new SSHWriter().string(signatureType).string(signatureBytes(signature)).toByteArray();
        } catch (CrypkiException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new CrypkiException("SSH signing failed for key " + keyId + ": " + ex.getMessage(), ex);
        }
    }

    private byte[] signatureBytes(byte[] signature) {
        if (RSA_SIGNATURE_TYPES.containsKey(algorithm)) {
            return signature;
        }
        // convert the ASN.1 sequence into the two mpints used by SSH
        ASN1Sequence sequence = ASN1Sequence.getInstance(signature);
        return new SSHWriter()
                .mpint(ASN1Integer.getInstance(sequence.getObjectAt(0)).getPositiveValue())
                .mpint(ASN1Integer.getInstance(sequence.getObjectAt(1)).getPositiveValue())
                .toByteArray();
    }
}
