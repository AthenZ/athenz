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
package io.athenz.server.aws.common.cert.impl;

import com.yahoo.athenz.crypki.CrypkiConsts;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.ssh.SSHKeyClient;

import java.security.PublicKey;
import java.security.Signature;
import java.util.Collection;
import java.util.HashMap;
import java.util.Map;

/**
 * SSH CA keys in AWS CloudHSM. The key id is the label shared by the private
 * and public key. Needs the CloudHSM JCE provider on the classpath and the PIN
 * file configured in {@code athenz.crypki.hsm.pin_path}. All keys are loaded at
 * startup.
 */
public class AwsCloudHsmSSHKeyClient implements SSHKeyClient {

    private final Map<String, AwsCloudHsmGenCaCert.HsmKey> keys = new HashMap<>();

    public AwsCloudHsmSSHKeyClient(Collection<String> labels, String pinPath) {
        if (pinPath == null || pinPath.isEmpty()) {
            throw new CrypkiException("Missing " + CrypkiConsts.PROP_HSM_PIN_PATH);
        }
        for (String label : labels) {
            try {
                keys.put(label, AwsCloudHsmGenCaCert.loadHsmKey(label, pinPath));
            } catch (Exception ex) {
                throw new CrypkiException("Unable to load CloudHSM SSH key " + label + ": " + ex.getMessage(), ex);
            }
        }
    }

    @Override
    public PublicKey getPublicKey(String keyId) {
        return key(keyId).publicKey;
    }

    @Override
    public byte[] sign(String keyId, byte[] data, String signingAlgorithm) {
        final AwsCloudHsmGenCaCert.HsmKey key = key(keyId);
        try {
            Signature signature = Signature.getInstance(signingAlgorithm, key.provider);
            signature.initSign(key.privateKey);
            signature.update(data);
            return signature.sign();
        } catch (Exception ex) {
            throw new CrypkiException("CloudHSM sign failed for " + keyId + ": " + ex.getMessage(), ex);
        }
    }

    private AwsCloudHsmGenCaCert.HsmKey key(String keyId) {
        final AwsCloudHsmGenCaCert.HsmKey key = keys.get(keyId);
        if (key == null) {
            throw new CrypkiException("CloudHSM SSH key is not loaded: " + keyId);
        }
        return key;
    }
}
