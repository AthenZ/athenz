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

import com.yahoo.athenz.common.server.ssh.SSHSigner;
import com.yahoo.athenz.common.server.ssh.SSHSignerFactory;
import com.yahoo.athenz.crypki.ssh.CrypkiSSHSigner;
import com.yahoo.athenz.crypki.ssh.SSHKeyClient;
import com.yahoo.athenz.crypki.ssh.SSHKeyMap;
import software.amazon.awssdk.services.kms.KmsClient;

/**
 * ZTS factory: {@code athenz.zts.ssh_signer_factory_class=io.athenz.server.aws.common.cert.impl.AwsKmsSSHSignerFactory}
 */
public class AwsKmsSSHSignerFactory implements SSHSignerFactory {

    @Override
    public SSHSigner create() {
        final SSHKeyMap keyMap = SSHKeyMap.fromProperties();
        return new CrypkiSSHSigner(SSHKeyClient.fromKms(new AwsKmsSSHClient(createKmsClient())), keyMap);
    }

    KmsClient createKmsClient() {
        return KmsClient.create();
    }
}
