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

import com.google.cloud.kms.v1.AsymmetricSignRequest;
import com.google.cloud.kms.v1.AsymmetricSignResponse;
import com.google.cloud.kms.v1.CryptoKeyVersion;
import com.google.cloud.kms.v1.GetPublicKeyRequest;
import com.google.cloud.kms.v1.KeyManagementServiceClient;
import com.google.cloud.kms.v1.PublicKey;
import com.google.protobuf.ByteString;
import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.common.server.ssh.SSHSigner;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.ssh.SSHConsts;
import com.yahoo.athenz.zts.SSHCertRequest;
import com.yahoo.athenz.zts.SSHCertRequestData;
import com.yahoo.athenz.zts.SSHCertRequestMeta;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.List;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class GcpKmsSSHSignerFactoryTest {

    private static final String KEY = "projects/p/locations/global/keyRings/r/cryptoKeys/host/cryptoKeyVersions/1";

    @BeforeMethod
    public void setup() throws Exception {
        Path map = Files.createTempFile("sshkeys", ".json");
        map.toFile().deleteOnExit();
        Files.writeString(map, "{\"host\":{\"default\":\"" + KEY + "\"}}");
        System.setProperty(SSHConsts.PROP_KEY_MAP_PATH, map.toString());
    }

    @AfterMethod
    public void reset() {
        System.clearProperty(SSHConsts.PROP_KEY_MAP_PATH);
    }

    @Test
    public void testCreate() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair ca = generator.generateKeyPair();

        KeyManagementServiceClient gcp = Mockito.mock(KeyManagementServiceClient.class);
        Mockito.when(gcp.getPublicKey(Mockito.any(GetPublicKeyRequest.class))).thenReturn(PublicKey.newBuilder()
                .setAlgorithm(CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_P384_SHA384)
                .setPem(Crypto.convertToPEMFormat(ca.getPublic())).build());
        Mockito.when(gcp.asymmetricSign(Mockito.any(AsymmetricSignRequest.class))).thenAnswer(call -> {
            Signature signature = Signature.getInstance("NONEwithECDSA");
            signature.initSign(ca.getPrivate());
            signature.update(((AsymmetricSignRequest) call.getArgument(0)).getDigest().getSha384().toByteArray());
            return AsymmetricSignResponse.newBuilder().setSignature(ByteString.copyFrom(signature.sign())).build();
        });
        SSHSigner signer = new GcpKmsSSHSignerFactory() {
            @Override
            KeyManagementServiceClient createKeyManagementServiceClient() {
                return gcp;
            }
        }.create();

        String subject = signer.getSignerCertificate("host", null);
        assertTrue(subject.startsWith("ecdsa-sha2-nistp384 "));
        SSHCertRequest request = new SSHCertRequest()
                .setCertRequestData(new SSHCertRequestData().setPrincipals(List.of("host1")).setPublicKey(subject))
                .setCertRequestMeta(new SSHCertRequestMeta().setCertType("host"));
        assertTrue(signer.generateCertificate(null, request, null, "host", null).getCertificates().get(0)
                .getCertificate().startsWith("ecdsa-sha2-nistp384-cert-v01@openssh.com "));
        ArgumentCaptor<AsymmetricSignRequest> captor = ArgumentCaptor.forClass(AsymmetricSignRequest.class);
        Mockito.verify(gcp).asymmetricSign(captor.capture());
        assertEquals(captor.getValue().getName(), KEY);
    }

    @Test
    public void testDefaultClient() throws Exception {
        KeyManagementServiceClient gcp = Mockito.mock(KeyManagementServiceClient.class);
        try (MockedStatic<KeyManagementServiceClient> kms = Mockito.mockStatic(KeyManagementServiceClient.class)) {
            kms.when(KeyManagementServiceClient::create).thenReturn(gcp);
            assertSame(new GcpKmsSSHSignerFactory().createKeyManagementServiceClient(), gcp);
            kms.when(KeyManagementServiceClient::create).thenThrow(new IOException("no credentials"));
            expectThrows(CrypkiException.class, () -> new GcpKmsSSHSignerFactory().create());
        }
    }
}
