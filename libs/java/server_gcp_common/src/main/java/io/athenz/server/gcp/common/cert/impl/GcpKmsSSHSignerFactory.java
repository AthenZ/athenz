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
package io.athenz.server.gcp.common.cert.impl;

import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.yahoo.athenz.common.server.ssh.SSHSigner;
import com.yahoo.athenz.common.server.ssh.SSHSignerFactory;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.kms.KmsCaCertificateStore;
import com.yahoo.athenz.crypki.ssh.CrypkiSSHSigner;
import com.yahoo.athenz.crypki.ssh.SSHKeyClient;
import com.yahoo.athenz.crypki.ssh.SSHKeyMap;

import java.io.IOException;

/**
 * ZTS factory: {@code athenz.zts.ssh_signer_factory_class=io.athenz.server.gcp.common.cert.impl.GcpKmsSSHSignerFactory}
 *
 * The keys in the SSH key map are full {@code .../cryptoKeyVersions/<n>} names.
 */
public class GcpKmsSSHSignerFactory implements SSHSignerFactory {

    @Override
    public SSHSigner create() {
        final SSHKeyMap keyMap = SSHKeyMap.fromProperties();
        try {
            return new CrypkiSSHSigner(SSHKeyClient.fromKms(new GcpKmsClient(createKeyManagementServiceClient(),
                    new KmsCaCertificateStore(null, null))), keyMap);
        } catch (IOException ex) {
            throw new CrypkiException("Unable to create GCP KMS client: " + ex.getMessage(), ex);
        }
    }

    KeyManagementServiceClient createKeyManagementServiceClient() throws IOException {
        return KeyManagementServiceClient.create();
    }
}
