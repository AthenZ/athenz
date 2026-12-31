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
package com.yahoo.athenz.zts;

import com.yahoo.athenz.auth.KeyStore;
import com.yahoo.athenz.instance.provider.InstanceConfirmation;
import com.yahoo.athenz.instance.provider.InstanceProvider;

import javax.net.ssl.SSLContext;
import java.security.PrivateKey;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

public class KeyRecordingInstanceProvider implements InstanceProvider {

    static final String REJECTED_KEY_ID = "rejected";
    static final String SECOND_REJECTED_KEY_ID = "rejected-by-second";

    static volatile Runnable initializeHook = null;

    final List<String> keyIds = new CopyOnWriteArrayList<>();

    @Override
    public void initialize(String provider, String endpoint, SSLContext sslContext, KeyStore keyStore) {
        final Runnable hook = initializeHook;
        if (hook != null) {
            hook.run();
        }
    }

    @Override
    public void setPrivateKey(PrivateKey key, String keyId, String sigAlg) {
        if (REJECTED_KEY_ID.equals(keyId)) {
            throw new IllegalArgumentException("Unable to create signer");
        }
        keyIds.add(keyId);
    }

    /**
     * Second provider class for sys.auth.zts that only rejects SECOND_REJECTED_KEY_ID.
     */
    public static class Second extends KeyRecordingInstanceProvider {
        @Override
        public void setPrivateKey(PrivateKey key, String keyId, String sigAlg) {
            if (SECOND_REJECTED_KEY_ID.equals(keyId)) {
                throw new IllegalArgumentException("Unable to create signer");
            }
            super.setPrivateKey(key, keyId, sigAlg);
        }
    }

    @Override
    public InstanceConfirmation confirmInstance(InstanceConfirmation confirmation) {
        return null;
    }

    @Override
    public InstanceConfirmation refreshInstance(InstanceConfirmation confirmation) {
        return null;
    }
}
