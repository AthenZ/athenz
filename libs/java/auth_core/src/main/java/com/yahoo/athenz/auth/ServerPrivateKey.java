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
package com.yahoo.athenz.auth;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.yahoo.athenz.auth.util.Crypto;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAKey;
import java.security.spec.ECParameterSpec;

public class ServerPrivateKey {

    private static final Logger LOG = LoggerFactory.getLogger(ServerPrivateKey.class);

    public static final String RSA   = "RSA";
    public static final String ECDSA = "ECDSA";

    /**
     * When true (default) RSA keys of every size sign JWS objects with RS256.
     * When false the algorithm follows the modulus size: RS384 for 3072-bit
     * and RS512 for 4096-bit or larger keys.
     */
    public static final String PROP_RSA_USE_RS256 = "athenz.auth.private_key_store.rsa_use_rs256";

    private final String id;
    private final PrivateKey key;
    private final String algorithm;

    /**
     * Create a server private key and derive its JWS signing algorithm.
     * @param key private key
     * @param id key identifier
     * @throws IllegalArgumentException if the key type or EC curve is not supported
     */
    public ServerPrivateKey(final PrivateKey key, final String id) {

        this.key = key;
        this.id = id;
        this.algorithm = resolveJwsAlgorithm(key, isRsaUseRS256());
    }

    /**
     * Return whether RSA keys are configured to always sign with RS256.
     * @return value of the athenz.auth.private_key_store.rsa_use_rs256 property (default true)
     */
    public static boolean isRsaUseRS256() {
        return Boolean.parseBoolean(System.getProperty(PROP_RSA_USE_RS256, "true"));
    }

    static String resolveJwsAlgorithm(final PrivateKey key, boolean rsaUseRS256) {

        final String keyAlgorithm = key.getAlgorithm();
        if (RSA.equalsIgnoreCase(keyAlgorithm)) {
            if (rsaUseRS256) {
                return JWSAlgorithm.RS256.getName();
            }
            // the published jwks derives the algorithm from the public key size
            // so we cannot pick an algorithm without knowing the key size

            if (!(key instanceof RSAKey)) {
                throw new IllegalArgumentException("RSA server key does not expose its modulus, "
                        + PROP_RSA_USE_RS256 + " must be set to true");
            }
            return getRsaJwsAlgorithm(((RSAKey) key).getModulus().bitLength());
        }

        if (Crypto.EC.equalsIgnoreCase(keyAlgorithm) || ECDSA.equalsIgnoreCase(keyAlgorithm)) {

            // keys from hardware backed key stores might not expose their
            // parameters, so we keep the default ES256 algorithm for those

            final ECParameterSpec ecParams = (key instanceof ECPrivateKey) ? ((ECPrivateKey) key).getParams() : null;
            if (ecParams == null) {
                LOG.warn("EC server key does not expose its curve, assuming P-256/ES256");
                return JWSAlgorithm.ES256.getName();
            }
            final Curve curve = Curve.forECParameterSpec(ecParams);
            if (Curve.P_256.equals(curve)) {
                return JWSAlgorithm.ES256.getName();
            } else if (Curve.P_384.equals(curve)) {
                return JWSAlgorithm.ES384.getName();
            } else if (Curve.P_521.equals(curve)) {
                return JWSAlgorithm.ES512.getName();
            }
            throw new IllegalArgumentException("Unsupported EC curve for server signing key: " + curve);
        }

        throw new IllegalArgumentException("Unsupported server signing key algorithm: " + keyAlgorithm);
    }

    /**
     * Return the JWS algorithm for an RSA key when the algorithm follows the key size.
     * The JWKS publisher uses the same mapping so the published alg matches the signer.
     * @param modulusBits RSA modulus size in bits
     * @return RS512 for 4096 bits or more, RS384 for 3072 bits or more, otherwise RS256
     */
    public static String getRsaJwsAlgorithm(int modulusBits) {
        if (modulusBits >= 4096) {
            return JWSAlgorithm.RS512.getName();
        } else if (modulusBits >= 3072) {
            return JWSAlgorithm.RS384.getName();
        }
        return JWSAlgorithm.RS256.getName();
    }

    public PrivateKey getKey() {
        return key;
    }

    public String getId() {
        return id;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    /**
     * Return the digest algorithm matching the JWS signing algorithm.
     * @return SHA256, SHA384 or SHA512
     */
    public String getDigestAlgorithm() {
        return Crypto.getDigestAlgorithm(algorithm);
    }
}
