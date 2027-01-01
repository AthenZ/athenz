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

import com.amazonaws.cloudhsm.jce.provider.CloudHsmProvider;
import com.amazonaws.cloudhsm.jce.provider.StubKeyStoreSpi;
import com.yahoo.athenz.common.server.ssh.SSHSigner;
import com.yahoo.athenz.crypki.CrypkiConsts;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.ssh.SSHConsts;
import com.yahoo.athenz.zts.SSHCertRequest;
import com.yahoo.athenz.zts.SSHCertRequestData;
import com.yahoo.athenz.zts.SSHCertRequestMeta;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest;
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse;
import software.amazon.awssdk.services.kms.model.KeySpec;
import software.amazon.awssdk.services.kms.model.MessageType;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SignResponse;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class AwsSSHSignerFactoryTest {

    private static final Provider BC = new BouncyCastleProvider();

    private KeyPair ca;
    private Path pin;

    @BeforeMethod
    public void setup() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        ca = generator.generateKeyPair();

        Path map = Files.createTempFile("sshkeys", ".json");
        map.toFile().deleteOnExit();
        Files.writeString(map, "{\"host\":{\"default\":\"host_ssh\"}}");
        System.setProperty(SSHConsts.PROP_KEY_MAP_PATH, map.toString());
        pin = Files.createTempFile("pin", ".txt");
        pin.toFile().deleteOnExit();
        Files.writeString(pin, "crypto-user:example-pin");
    }

    @AfterMethod
    public void reset() {
        StubKeyStoreSpi.key = null;
        StubKeyStoreSpi.publicKey = null;
        Security.removeProvider(CloudHsmProvider.PROVIDER_NAME);
        System.clearProperty(SSHConsts.PROP_KEY_MAP_PATH);
        System.clearProperty(CrypkiConsts.PROP_HSM_PIN_PATH);
    }

    private static void assertIssues(SSHSigner signer) throws Exception {
        String subject = signer.getSignerCertificate("host", null);
        assertTrue(subject.startsWith("ecdsa-sha2-nistp384 "));
        SSHCertRequest request = new SSHCertRequest()
                .setCertRequestData(new SSHCertRequestData().setPrincipals(List.of("host1")).setPublicKey(subject))
                .setCertRequestMeta(new SSHCertRequestMeta().setCertType("host"));
        assertTrue(signer.generateCertificate(null, request, null, "host", null).getCertificates().get(0)
                .getCertificate().startsWith("ecdsa-sha2-nistp384-cert-v01@openssh.com "));
    }

    @Test
    public void testKmsFactory() throws Exception {
        KmsClient aws = Mockito.mock(KmsClient.class);
        Mockito.when(aws.getPublicKey(Mockito.any(GetPublicKeyRequest.class))).thenReturn(GetPublicKeyResponse.builder()
                .keySpec(KeySpec.ECC_NIST_P384)
                .publicKey(SdkBytes.fromByteArray(ca.getPublic().getEncoded())).build());
        Mockito.when(aws.sign(Mockito.any(SignRequest.class))).thenAnswer(call -> {
            Signature signature = Signature.getInstance("NONEwithECDSA");
            signature.initSign(ca.getPrivate());
            signature.update(((SignRequest) call.getArgument(0)).message().asByteArray());
            return SignResponse.builder().signature(SdkBytes.fromByteArray(signature.sign())).build();
        });
        assertIssues(new AwsKmsSSHSignerFactory() {
            @Override
            KmsClient createKmsClient() {
                return aws;
            }
        }.create());

        ArgumentCaptor<SignRequest> captor = ArgumentCaptor.forClass(SignRequest.class);
        Mockito.verify(aws).sign(captor.capture());
        assertEquals(captor.getValue().keyId(), "alias/host_ssh");
        assertEquals(captor.getValue().messageType(), MessageType.DIGEST);
        assertEquals(captor.getValue().message().asByteArray().length, 48);
        assertEquals(captor.getValue().signingAlgorithm(), SigningAlgorithmSpec.ECDSA_SHA_384);

        assertEquals(AwsKmsSSHClient.digest(new byte[1], "SHA256withRSA").length, 32);
        assertEquals(AwsKmsSSHClient.digest(new byte[1], "SHA512withRSA").length, 64);
        expectThrows(CrypkiException.class, () -> AwsKmsSSHClient.digest(new byte[1], "unknown"));
    }

    @Test
    public void testKmsFactoryDefaultClient() {
        KmsClient aws = Mockito.mock(KmsClient.class);
        try (MockedStatic<KmsClient> kms = Mockito.mockStatic(KmsClient.class)) {
            kms.when(KmsClient::create).thenReturn(aws);
            assertSame(new AwsKmsSSHSignerFactory().createKmsClient(), aws);
        }
    }

    @Test
    public void testCloudHsmFactory() throws Exception {
        CloudHsmProvider hsm = new CloudHsmProvider();
        hsm.put("Signature.SHA384withECDSA", BC.getService("Signature", "SHA384withECDSA").getClassName());
        Security.addProvider(hsm);
        StubKeyStoreSpi.key = ca.getPrivate();
        StubKeyStoreSpi.publicKey = ca.getPublic();

        AwsCloudHsmSSHSignerFactory factory = new AwsCloudHsmSSHSignerFactory();
        expectThrows(CrypkiException.class, factory::create);
        expectThrows(CrypkiException.class, () -> new AwsCloudHsmSSHKeyClient(List.of("host_ssh"), ""));

        System.setProperty(CrypkiConsts.PROP_HSM_PIN_PATH, pin.toString());
        assertIssues(factory.create());

        AwsCloudHsmSSHKeyClient client = new AwsCloudHsmSSHKeyClient(List.of("host_ssh"), pin.toString());
        assertEquals(Base64.getEncoder().encodeToString(client.getPublicKey("host_ssh").getEncoded()),
                Base64.getEncoder().encodeToString(ca.getPublic().getEncoded()));
        expectThrows(CrypkiException.class, () -> client.getPublicKey("unknown"));
        expectThrows(CrypkiException.class, () -> client.sign("host_ssh", new byte[1], "unknown"));

        StubKeyStoreSpi.key = null;
        expectThrows(CrypkiException.class, factory::create);
    }
}
