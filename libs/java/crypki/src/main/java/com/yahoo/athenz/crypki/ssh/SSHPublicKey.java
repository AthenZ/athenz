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
import org.bouncycastle.jce.ECNamedCurveTable;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/**
 * Subject public key of an SSH certificate request, in the OpenSSH
 * {@code <type> <base64> [comment]} format.
 */
final class SSHPublicKey {

    private static final String CERT_SUFFIX = "-cert-v01@openssh.com";
    private static final int MIN_RSA_BITS = 2048;
    private static final int MAX_RSA_BITS = 16384;
    private static final int ED25519_KEY_LENGTH = 32;

    private static final Map<String, String> CERT_TYPES = Map.of(
            "ssh-rsa", "ssh-rsa" + CERT_SUFFIX,
            "ssh-ed25519", "ssh-ed25519" + CERT_SUFFIX,
            "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256" + CERT_SUFFIX,
            "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384" + CERT_SUFFIX,
            "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521" + CERT_SUFFIX,
            "sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519" + CERT_SUFFIX,
            "sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256" + CERT_SUFFIX);

    private final String type;
    private final byte[] parameters;

    private SSHPublicKey(String type, byte[] parameters) {
        this.type = type;
        this.parameters = parameters;
    }

    String getCertType() {
        return CERT_TYPES.get(type);
    }

    /**
     * The key blob without its leading type string, which is exactly what an
     * OpenSSH certificate carries between the nonce and the serial number.
     */
    byte[] getParameters() {
        return parameters;
    }

    static SSHPublicKey parse(String value) {
        final String[] fields = value == null ? new String[0] : value.strip().split("\\s+", 3);
        if (fields.length < 2 || !CERT_TYPES.containsKey(fields[0])) {
            throw new CrypkiException(400, "Unsupported SSH public key");
        }
        try {
            ByteBuffer blob = ByteBuffer.wrap(Base64.getDecoder().decode(fields[1]));
            if (!fields[0].equals(new String(string(blob), StandardCharsets.UTF_8))) {
                throw new IllegalArgumentException("key type mismatch");
            }
            byte[] parameters = Arrays.copyOfRange(blob.array(), blob.position(), blob.limit());
            validate(fields[0], blob);
            if (blob.hasRemaining()) {
                throw new IllegalArgumentException("trailing data");
            }
            return new SSHPublicKey(fields[0], parameters);
        } catch (RuntimeException ex) {
            throw new CrypkiException(400, "Invalid SSH public key: " + ex.getMessage());
        }
    }

    private static void validate(String type, ByteBuffer blob) {
        if (type.equals("ssh-rsa")) {
            BigInteger exponent = new BigInteger(string(blob));
            BigInteger modulus = new BigInteger(string(blob));
            if (exponent.compareTo(BigInteger.valueOf(3)) < 0 || !exponent.testBit(0) || modulus.signum() <= 0
                    || modulus.bitLength() < MIN_RSA_BITS || modulus.bitLength() > MAX_RSA_BITS) {
                throw new IllegalArgumentException("invalid RSA key");
            }
            return;
        }
        if (type.contains("ed25519")) {
            if (string(blob).length != ED25519_KEY_LENGTH) {
                throw new IllegalArgumentException("invalid Ed25519 key");
            }
        } else {
            validatePoint(type, new String(string(blob), StandardCharsets.UTF_8), string(blob));
        }
        // security keys carry the application the key is bound to
        if (type.startsWith("sk-") && string(blob).length == 0) {
            throw new IllegalArgumentException("missing security key application");
        }
    }

    private static void validatePoint(String type, String curve, byte[] point) {
        final String expected = type.substring(type.indexOf("nistp")).replace("@openssh.com", "");
        if (!curve.equals(expected)) {
            throw new IllegalArgumentException("curve mismatch");
        }
        // only the uncompressed form is valid in SSH. decodePoint rejects
        // points that are not on the curve
        if (point.length == 0 || point[0] != 0x04) {
            throw new IllegalArgumentException("invalid EC point");
        }
        ECNamedCurveTable.getParameterSpec(curve.replace("nistp", "P-")).getCurve().decodePoint(point);
    }

    private static byte[] string(ByteBuffer blob) {
        int length = blob.getInt();
        if (length < 0 || length > blob.remaining()) {
            throw new IllegalArgumentException("truncated data");
        }
        byte[] value = new byte[length];
        blob.get(value);
        return value;
    }
}
