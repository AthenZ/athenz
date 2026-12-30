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
package com.yahoo.athenz.instance.provider.impl;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.fail;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import com.yahoo.athenz.instance.provider.InstanceConfirmation;
import com.yahoo.athenz.instance.provider.InstanceProvider;
import com.yahoo.athenz.instance.provider.ProviderResourceException;
import com.yahoo.rdl.JSON;
import com.yahoo.rdl.Struct;
import com.yahoo.rdl.Timestamp;

public class InstanceAWSECSProviderTest {
    
    @BeforeMethod
    public void setup() {
        System.setProperty(InstanceAWSProvider.AWS_PROP_DNS_SUFFIX, "athenz.cloud");
    }
    
    @AfterMethod
    public void shutdown() {
        System.clearProperty(InstanceAWSProvider.AWS_PROP_DNS_SUFFIX);
    }
    
    @Test
    public void testInitializeDefaults() {
        InstanceAWSECSProvider provider = new InstanceAWSECSProvider();
        provider.initialize("provider", "com.yahoo.athenz.instance.provider.impl.InstanceAWSECSProvider", null, null);
        assertEquals((long)provider.bootTimeOffsetSeconds.get(), 0);
        provider.close();
    }
    
    @Test
    public void testValidateAWSDocumentInvalidBootTime() {
        
        StringBuilder errMsg = new StringBuilder(256);
        StringBuilder privateIp = new StringBuilder(64);

        MockInstanceAWSECSProvider provider = new MockInstanceAWSECSProvider();
        System.setProperty(InstanceAWSUtils.AWS_PROP_PUBLIC_CERT, "src/test/resources/aws_public.cert");
        provider.initialize("athenz.aws-ecs.us-west-2", "com.yahoo.athenz.instance.provider.impl.InstanceAWSECSProvider", null, null);
        
        String bootTime = Timestamp.fromMillis(System.currentTimeMillis() - 1000000).toString();
        AWSAttestationData data = new AWSAttestationData();
        data.setDocument("{\"accountId\": \"1234\",\"pendingTime\": \""
                + bootTime + "\",\"region\": \"us-west-2\",\"instanceId\": \"i-1234\"}");
        data.setSignature("signature");
        Map<String, String> certSignerAttrs = new HashMap<>();
        assertTrue(provider.validateAWSDocument("athenz.aws-ecs.us-west-2", data,
                "1234", "i-1234", true, privateIp, certSignerAttrs, errMsg));
        assertEquals(certSignerAttrs, Map.of(InstanceProvider.ZTS_CERT_SIGNER_ATTR_AWS_RUNTIME_ACCOUNT, "1234",
                InstanceProvider.ZTS_CERT_SIGNER_ATTR_AWS_RUNTIME_REGION, "us-west-2"));
    }
    
    @Test
    public void testEmptyRefreshAttestationData() {
        InstanceAWSECSProvider provider = new InstanceAWSECSProvider();
        provider.initialize("provider", "com.yahoo.athenz.instance.provider.impl.InstanceAWSECSProvider", null, null);

        InstanceConfirmation confirmation = new InstanceConfirmation();
        try {
            provider.refreshInstance(confirmation);
            fail();
        } catch (ProviderResourceException ex) {
            assertEquals(ex.getCode(), ProviderResourceException.FORBIDDEN);
        }
        
        confirmation.setAttestationData("");
        try {
            provider.refreshInstance(confirmation);
            fail();
        } catch (ProviderResourceException ex) {
            assertEquals(ex.getCode(), ProviderResourceException.FORBIDDEN);
        }
    }
    
    @Test
    public void testGetInstanceId() {
        InstanceAWSECSProvider provider = new InstanceAWSECSProvider();
        provider.initialize("provider", "com.yahoo.athenz.instance.provider.impl.InstanceAWSECSProvider", null, null);

        AWSAttestationData data = new AWSAttestationData();
        data.setTaskid("task1234");
        assertEquals(provider.getInstanceId(data, null, "id-1234"), "task1234");
        
        data.setTaskid(null);
        Struct doc = new Struct();
        doc.put(InstanceAWSProvider.ATTR_INSTANCE_ID, "data1234");
        assertEquals(provider.getInstanceId(data, doc, "data1234"), "data1234");

        data.setTaskid("");
        assertEquals(provider.getInstanceId(data, doc, "id-1234"), "id-1234");
        
        data.setTaskid("task1234");
        assertEquals(provider.getInstanceId(data, doc, "id-1234"), "task1234");
    }

    @Test
    public void testAttestedSshPrincipals() {

        AWSAttestationData data = new AWSAttestationData();
        data.setDocument("{\"instanceId\": \"i-1234\"}");
        final String attestationData = JSON.string(data);

        // task ids in both formats and the instance id from the document

        for (String instanceId : List.of("776b2c2e6bfb4328bd04204536cfb7f2",
                "776b2c2e-6bfb-4328-bd04-204536cfb7f2", "i-1234")) {
            assertEquals(attestedSshPrincipals(attestationData, true, instanceId), instanceId);
        }

        for (String instanceId : List.of("host1.athenz.io", "host1", "i-5678", "",
                "776b2c2e6bfb4328bd04204536cfb7f2.athenz.io")) {
            assertNull(attestedSshPrincipals(attestationData, true, instanceId));
        }

        // no document and a document without an instance id

        assertNull(attestedSshPrincipals(JSON.string(new AWSAttestationData()), false, "i-1234"));
        data.setDocument("{\"accountId\": \"1234\"}");
        assertNull(attestedSshPrincipals(JSON.string(data), true, "i-1234"));
    }

    private static String attestedSshPrincipals(final String attestationData, boolean instanceDocumentCreds,
            final String instanceId) {
        InstanceConfirmation confirmation = new InstanceConfirmation().setAttestationData(attestationData);
        new InstanceAWSECSProvider().setConfirmationAttributes(confirmation, instanceDocumentCreds,
                "10.1.2.3", instanceId);
        assertEquals(confirmation.getAttributes().get(InstanceProvider.ZTS_CERT_SSH),
                Boolean.toString(instanceDocumentCreds));
        assertEquals(confirmation.getAttributes().get(InstanceProvider.ZTS_INSTANCE_PRIVATE_IP), "10.1.2.3");
        return confirmation.getAttributes().get(InstanceProvider.ZTS_ATTESTED_SSH_CERT_PRINCIPALS);
    }
}
