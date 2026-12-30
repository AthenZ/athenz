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

import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.kms.KmsCaCertificateStore;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.MessageType;
import software.amazon.awssdk.services.kms.model.SignRequest;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * AWS KMS client for SSH CA keys. The key id is the AWS key itself, there is
 * no CA certificate map. Sends the digest of the data because KMS limits a raw
 * message to 4096 bytes, which a certificate with many source addresses can
 * exceed.
 */
public class AwsKmsSSHClient extends AwsKmsClient {

    private final KmsClient client;

    public AwsKmsSSHClient(KmsClient client) {
        super(client, new KmsCaCertificateStore(null, null));
        this.client = client;
    }

    @Override
    public byte[] sign(String keyId, byte[] data, String signingAlgorithm) {
        return client.sign(SignRequest.builder()
                .keyId(toAwsKeyId(keyId))
                .message(SdkBytes.fromByteArray(digest(data, signingAlgorithm)))
                .messageType(MessageType.DIGEST)
                .signingAlgorithm(toAwsAlgorithm(signingAlgorithm))
                .build()).signature().asByteArray();
    }

    static byte[] digest(byte[] data, String signingAlgorithm) {
        // SHA384withECDSA -> SHA-384
        final String name = signingAlgorithm.replaceFirst("^SHA(\\d+)with.*$", "SHA-$1");
        try {
            return MessageDigest.getInstance(name).digest(data);
        } catch (NoSuchAlgorithmException ex) {
            throw new CrypkiException("Unsupported KMS signing algorithm: " + signingAlgorithm, ex);
        }
    }
}
