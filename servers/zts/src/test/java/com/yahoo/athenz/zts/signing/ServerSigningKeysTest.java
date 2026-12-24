/*
 *  Copyright The Athenz Authors
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package com.yahoo.athenz.zts.signing;

import com.yahoo.athenz.auth.ServerPrivateKey;
import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.zms.PublicKeyEntry;
import com.yahoo.athenz.zts.ZTSConsts;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import java.util.List;

import static org.testng.Assert.*;

public class ServerSigningKeysTest {

    private ServerPrivateKey ecKey;
    private ServerPrivateKey ec384Key;
    private ServerPrivateKey rsaKey;

    @BeforeClass
    public void setup() throws Exception {
        ecKey = new ServerPrivateKey(Crypto.generateECPrivateKey("prime256v1"), "ec-1");
        ec384Key = new ServerPrivateKey(Crypto.generateECPrivateKey("secp384r1"), "ec-384");
        rsaKey = new ServerPrivateKey(Crypto.generateRSAPrivateKey(2048), "rsa-1");
    }

    @Test
    public void testKeysAndAlgorithms() {
        ServerSigningKeys keys = new ServerSigningKeys(rsaKey, ecKey, null);
        assertEquals(keys.keys(), List.of(ecKey, rsaKey));
        assertEquals(keys.algorithms(), List.of("ES256", "RS256"));

        ServerSigningKeys origOnly = new ServerSigningKeys(null, null, rsaKey);
        assertEquals(origOnly.keys(), List.of(rsaKey));
        assertEquals(origOnly.algorithms(), List.of("RS256"));

        ServerSigningKeys sameAlgorithm = new ServerSigningKeys(null, ecKey, new ServerPrivateKey(ecKey.getKey(), "x"));
        assertEquals(sameAlgorithm.algorithms(), List.of("ES256"));

        assertEquals(new ServerSigningKeys(null, ec384Key, null).algorithms(), List.of("ES384"));
        assertTrue(new ServerSigningKeys(null, null, null).keys().isEmpty());
    }

    @Test
    public void testGetServerAndSignPrivateKey() {
        ServerSigningKeys keys = new ServerSigningKeys(rsaKey, ecKey, null);
        assertSame(keys.getServerPrivateKey(ZTSConsts.EC), ecKey);
        assertSame(keys.getServerPrivateKey(ZTSConsts.RSA), rsaKey);
        assertSame(keys.getSignPrivateKey(null, ZTSConsts.RSA), rsaKey);
        assertSame(keys.getSignPrivateKey("ec", ZTSConsts.RSA), ecKey);

        ServerSigningKeys ecOnly = new ServerSigningKeys(null, ecKey, null);
        assertSame(ecOnly.getServerPrivateKey(ZTSConsts.RSA), ecKey);
        assertSame(ecOnly.getSignPrivateKey("rsa", ZTSConsts.EC), ecKey);
    }

    @Test
    public void testPublicKeys() {
        ServerSigningKeys keys = new ServerSigningKeys(rsaKey, new ServerPrivateKey(ecKey.getKey(), null), null);
        List<PublicKeyEntry> publicKeys = keys.publicKeys();
        assertEquals(publicKeys.size(), 1);
        assertEquals(publicKeys.get(0).getId(), "rsa-1");
        assertEquals(Crypto.loadPublicKey(Crypto.ybase64DecodeString(publicKeys.get(0).getKey())),
                Crypto.extractPublicKey(rsaKey.getKey()));
    }
}
