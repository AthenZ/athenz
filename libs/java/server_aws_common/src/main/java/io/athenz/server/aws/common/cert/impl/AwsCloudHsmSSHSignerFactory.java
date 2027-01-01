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
import com.yahoo.athenz.crypki.CrypkiConsts;
import com.yahoo.athenz.crypki.ssh.CrypkiSSHSigner;
import com.yahoo.athenz.crypki.ssh.SSHKeyMap;

/**
 * ZTS factory: {@code athenz.zts.ssh_signer_factory_class=io.athenz.server.aws.common.cert.impl.AwsCloudHsmSSHSignerFactory}
 */
public class AwsCloudHsmSSHSignerFactory implements SSHSignerFactory {

    @Override
    public SSHSigner create() {
        final SSHKeyMap keyMap = SSHKeyMap.fromProperties();
        return new CrypkiSSHSigner(new AwsCloudHsmSSHKeyClient(keyMap.getKeyIds(),
                System.getProperty(CrypkiConsts.PROP_HSM_PIN_PATH)), keyMap);
    }
}
