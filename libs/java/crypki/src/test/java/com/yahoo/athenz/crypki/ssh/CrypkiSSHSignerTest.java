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
package com.yahoo.athenz.crypki.ssh;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.yahoo.athenz.auth.Authorizer;
import com.yahoo.athenz.auth.Principal;
import com.yahoo.athenz.common.server.ServerResourceException;
import com.yahoo.athenz.common.server.ssh.SSHCertRecord;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.kms.KmsClient;
import com.yahoo.athenz.zts.SSHCertRequest;
import com.yahoo.athenz.zts.SSHCertRequestData;
import com.yahoo.athenz.zts.SSHCertRequestMeta;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.mockito.Mockito;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotEquals;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class CrypkiSSHSignerTest {

    private static final String DEFAULT_MAP = "{\"host\":{\"default\":\"host-ca\",\"tenant\":\"tenant-ca\"},"
            + "\"user\":{\"default\":\"user-ca\"}}";

    private final Map<String, KeyPair> keys = new HashMap<>();
    private final Map<String, String> algorithms = new HashMap<>();
    private Authorizer authorizer;
    private Principal principal;
    private String subjectKey;

    private class LocalKeyClient implements SSHKeyClient {
        @Override
        public PublicKey getPublicKey(String keyId) {
            return keys.get(keyId).getPublic();
        }

        @Override
        public String getSigningAlgorithm(String keyId) {
            return algorithms.containsKey(keyId) ? algorithms.get(keyId) : SSHKeyClient.super.getSigningAlgorithm(keyId);
        }

        @Override
        public byte[] sign(String keyId, byte[] data, String signingAlgorithm) {
            return CrypkiSSHSignerTest.sign(keys.get(keyId), data, signingAlgorithm);
        }
    }

    /** Decoded certificate. */
    private static final class Cert {
        String type;
        List<byte[]> keyFields = new ArrayList<>();
        long serial;
        int certType;
        String keyId;
        List<String> principals = new ArrayList<>();
        long validAfter;
        long validBefore;
        Map<String, String> critical;
        Map<String, String> extensions;
        byte[] caKey;
        String signatureType;
        byte[] signature;
        byte[] tbs;
    }

    @BeforeMethod
    public void setup() throws Exception {
        keys.clear();
        algorithms.clear();
        keys.put("host-ca", ecKey("secp384r1"));
        keys.put("user-ca", ecKey("secp384r1"));
        keys.put("tenant-ca", ecKey("secp256r1"));
        subjectKey = ecPublicKey("nistp256", ecKey("secp256r1"));
        System.setProperty(SSHConsts.PROP_USER_AUTHZ_DOMAIN, "ssh.admin");
        authorizer = Mockito.mock(Authorizer.class);
        principal = Mockito.mock(Principal.class);
        Mockito.when(principal.getDomain()).thenReturn("sports");
        Mockito.when(principal.getFullName()).thenReturn("sports.api");
    }

    @AfterMethod
    public void clearProperties() {
        for (String name : List.of(SSHConsts.PROP_KEY_MAP_PATH, SSHConsts.PROP_USER_CERT_EXPIRY_MINS,
                SSHConsts.PROP_HOST_CERT_EXPIRY_MINS, SSHConsts.PROP_HOST_KEY_ID_SUFFIX,
                SSHConsts.PROP_AUTHZ_RESOURCE_PREFIX, SSHConsts.PROP_USER_AUTHZ_DOMAIN,
                SSHConsts.PROP_USER_KEY_ID_HW_KEY, SSHConsts.PROP_REQUEST_AUTHORIZER_CLASS)) {
            System.clearProperty(name);
        }
    }

    private static KeyPair ecKey(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static KeyPair rsaKey(int bits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits);
        return generator.generateKeyPair();
    }

    private static byte[] sign(KeyPair pair, byte[] data, String algorithm) {
        try {
            Signature signature = Signature.getInstance(algorithm, new BouncyCastleProvider());
            signature.initSign(pair.getPrivate());
            signature.update(data);
            return signature.sign();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static byte[] point(KeyPair pair) {
        return org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded())
                .getPublicKeyData().getBytes();
    }

    private static String key(String type, byte[]... fields) {
        SSHWriter writer = new SSHWriter().string(type);
        for (byte[] field : fields) {
            writer.string(field);
        }
        return type + " " + Base64.getEncoder().encodeToString(writer.toByteArray());
    }

    private static String ecPublicKey(String curve, KeyPair pair) {
        return key("ecdsa-sha2-" + curve, bytes(curve), point(pair));
    }

    private static byte[] bytes(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static SSHKeyMap keyMap(String json) throws Exception {
        Path file = Files.createTempFile("sshkeys", ".json");
        file.toFile().deleteOnExit();
        Files.writeString(file, json);
        System.setProperty(SSHConsts.PROP_KEY_MAP_PATH, file.toString());
        return SSHKeyMap.fromProperties();
    }

    private CrypkiSSHSigner signer() throws Exception {
        CrypkiSSHSigner signer = new CrypkiSSHSigner(new LocalKeyClient(), keyMap(DEFAULT_MAP));
        signer.setAuthorizer(authorizer);
        return signer;
    }

    private SSHCertRequest request(String type, String... principals) {
        return new SSHCertRequest()
                .setCertRequestData(new SSHCertRequestData().setPrincipals(Arrays.asList(principals))
                        .setPublicKey(subjectKey + " comment\n"))
                .setCertRequestMeta(new SSHCertRequestMeta().setCertType(type).setOrigin("10.1.2.3")
                        .setRequestor("sports.api").setTransId("1234"));
    }

    @Test
    public void testUserNamesAreLowerCase() throws Exception {
        allow("ssh.admin:aws.ssh_user.alice");
        CrypkiSSHSigner signer = signer();
        assertEquals(parse(issue(signer, principal, request("user", "ALICE")), 2).principals, List.of("alice"));
        Mockito.verify(authorizer).access("ssh_request", "ssh.admin:aws.ssh_user.alice", principal, null);
        Mockito.verifyNoMoreInteractions(authorizer);
    }

    @Test(timeOut = 10000)
    public void testLongSourceAddress() {
        for (String source : List.of(":".repeat(200000) + "x", "1".repeat(200000), "a.".repeat(100000))) {
            assertFalse(SSHSourceAddress.isIpAddress(source));
        }
    }

    @Test
    public void testUserKeyIdHwKey() throws Exception {
        allow("ssh.admin:aws.ssh_user.joe");
        System.setProperty(SSHConsts.PROP_USER_KEY_ID_HW_KEY, "true");
        final String keyId = parse(issue(signer(), principal, request("user", "joe")), 2).keyId;
        assertTrue(keyId.contains("\"isHWKey\":true"), keyId);
    }

    @Test
    public void testKeyIdRequester() throws Exception {
        allow("ssh.admin:aws.ssh_user.joe");
        allow("sports:aws.ssh_host.api");
        SSHCertRecord record = new SSHCertRecord();
        record.setService("sports.api");
        record.setPrincipals("host1");
        CrypkiSSHSigner signer = signer();

        // the requestor in the request is never used. for role certificates it
        // is the principal that the certificate was issued to, if known

        for (String rolePrincipal : new String[] {null, "", "weather.db"}) {
            Mockito.when(principal.getRolePrincipalName()).thenReturn(rolePrincipal);
            final String expected = "weather.db".equals(rolePrincipal) ? "weather.db" : "sports.api";

            SSHCertRequest user = request("user", "joe");
            user.getCertRequestMeta().setRequestor("other.user");
            assertEquals(new ObjectMapper().readTree(parse(issue(signer, principal, user), 2).keyId)
                    .get("reqUser").asText(), expected);

            SSHCertRequest host = request("host", "host1");
            host.getCertRequestMeta().setRequestor("other.user");
            final String keyId = parse(signer.generateCertificate(principal, host, record, null, null)
                    .getCertificates().get(0).getCertificate(), 2).keyId;
            assertTrue(keyId.contains(", reqU=" + expected + ", "), keyId);
        }
    }

    @Test
    public void testHostKeyIdValues() throws Exception {
        SSHCertRequest request = request("host", "host1;=reqU=other.user");
        request.getCertRequestMeta().setOrigin("10.1.2.3, isHWKey=true").setTransId("1\nfake")
                .setKeyIdPrincipals(List.of("host1, reqU=other.user", "::1"));
        final String keyId = parse(issue(signer(), null, request), 2).keyId;
        assertEquals(keyId.replaceFirst("crTime=\\d{8}T\\d{6}", "crTime=")
                        .replaceFirst("transID=\\d{13}", "transID="),
                "prins=host1__reqU_other.user, crTime=, host=10.1.2.3__isHWKey_true, reqU=, "
                + "reqIP=10.1.2.3__isHWKey_true, transID=, isHWKey=false, touchPolicy=0, "
                + "isFirefighter=false, isHeadless=true");
    }

    @Test
    public void testUserAuthzDomain() throws Exception {

        // access in the domain of the principal does not count

        allow("sports:aws.ssh_user.root");
        CrypkiSSHSigner signer = signer();
        assertRejected(403, "ssh.admin:aws.ssh_user.root", () -> issue(signer, principal, request("user", "root")));

        for (String domain : new String[] {null, " "}) {
            if (domain == null) {
                System.clearProperty(SSHConsts.PROP_USER_AUTHZ_DOMAIN);
            } else {
                System.setProperty(SSHConsts.PROP_USER_AUTHZ_DOMAIN, domain);
            }
            CrypkiSSHSigner noDomain = signer();
            assertRejected(403, "user_authz_domain is not configured",
                    () -> issue(noDomain, principal, request("user", "root")));
        }
    }

    private void allow(String resource) {
        Mockito.when(authorizer.access("ssh_request", resource, principal, null)).thenReturn(true);
    }

    private static String issue(CrypkiSSHSigner signer, Principal principal, SSHCertRequest request)
            throws ServerResourceException {
        return signer.generateCertificate(principal, request, null, null, null)
                .getCertificates().get(0).getCertificate();
    }

    private void assertNotCreated(String message) {
        CrypkiException ex = expectThrows(CrypkiException.class, this::signer);
        assertTrue(ex.getMessage().contains(message), ex.getMessage());
    }

    // the reason of a server error is only available as the cause

    private static void assertServerError(String reason, org.testng.Assert.ThrowingRunnable call) {
        ServerResourceException ex = expectThrows(ServerResourceException.class, call);
        assertEquals(ex.getCode(), 500);
        assertEquals(ex.getMessage(), "Unable to generate SSH certificate");
        assertTrue(ex.getCause().getMessage().contains(reason), ex.getCause().getMessage());
    }

    private static void assertRejected(int code, String message, org.testng.Assert.ThrowingRunnable call) {
        ServerResourceException ex = expectThrows(ServerResourceException.class, call);
        assertEquals(ex.getCode(), code, ex.getMessage());
        assertTrue(ex.getMessage().contains(message), ex.getMessage());
    }

    private static byte[] read(ByteBuffer buffer) {
        byte[] value = new byte[buffer.getInt()];
        buffer.get(value);
        return value;
    }

    private static String text(ByteBuffer buffer) {
        return new String(read(buffer), StandardCharsets.UTF_8);
    }

    private static Map<String, String> options(byte[] data) {
        Map<String, String> options = new java.util.LinkedHashMap<>();
        ByteBuffer buffer = ByteBuffer.wrap(data);
        while (buffer.hasRemaining()) {
            String name = text(buffer);
            byte[] value = read(buffer);
            options.put(name, value.length == 0 ? "" : text(ByteBuffer.wrap(value)));
        }
        return options;
    }

    private static Cert parse(String certificate, int keyFields) {
        assertTrue(certificate.endsWith("\n"));
        String[] parts = certificate.strip().split(" ");
        ByteBuffer buffer = ByteBuffer.wrap(Base64.getDecoder().decode(parts[1]));
        Cert cert = new Cert();
        cert.type = text(buffer);
        assertEquals(cert.type, parts[0]);
        assertEquals(read(buffer).length, 32);
        for (int i = 0; i < keyFields; i++) {
            cert.keyFields.add(read(buffer));
        }
        cert.serial = buffer.getLong();
        cert.certType = buffer.getInt();
        cert.keyId = text(buffer);
        ByteBuffer principals = ByteBuffer.wrap(read(buffer));
        while (principals.hasRemaining()) {
            cert.principals.add(text(principals));
        }
        cert.validAfter = buffer.getLong();
        cert.validBefore = buffer.getLong();
        cert.critical = options(read(buffer));
        cert.extensions = options(read(buffer));
        assertEquals(read(buffer).length, 0);
        cert.caKey = read(buffer);
        cert.tbs = Arrays.copyOf(buffer.array(), buffer.position());
        ByteBuffer signature = ByteBuffer.wrap(read(buffer));
        assertTrue(!buffer.hasRemaining());
        cert.signatureType = text(signature);
        cert.signature = read(signature);
        assertTrue(!signature.hasRemaining());
        return cert;
    }

    private static void assertSigned(Cert cert, KeyPair ca, String algorithm) throws Exception {
        byte[] signature = cert.signature;
        if (algorithm.endsWith("ECDSA")) {
            ByteBuffer buffer = ByteBuffer.wrap(signature);
            signature = new DERSequence(new ASN1Integer[]{new ASN1Integer(new BigInteger(read(buffer))),
                    new ASN1Integer(new BigInteger(read(buffer)))}).getEncoded();
        }
        Signature verifier = Signature.getInstance(algorithm, new BouncyCastleProvider());
        verifier.initVerify(ca.getPublic());
        verifier.update(cert.tbs);
        assertTrue(verifier.verify(signature));
    }

    @Test
    public void testUserCertificate() throws Exception {
        allow("ssh.admin:aws.ssh_user.joe");
        allow("ssh.admin:aws.ssh_user.jane");
        CrypkiSSHSigner signer = signer();
        assertTrue(signer.isCertRequestDataRequired());

        SSHCertRequest request = request("user", "joe", "jane");
        request.getCertRequestData().setSources(List.of("10.0.0.0/8", "10.1.2.3", "::1")).setCommand("uptime");
        long now = Instant.now().getEpochSecond();
        Cert cert = parse(signer.generateCertificate(principal, request, null, "user", "")
                .getCertificates().get(0).getCertificate(), 2);

        assertEquals(cert.type, "ecdsa-sha2-nistp256-cert-v01@openssh.com");
        assertEquals(cert.certType, 1);
        assertTrue(cert.serial >= 0);
        assertEquals(cert.principals, List.of("joe", "jane"));
        assertTrue(Math.abs(cert.validAfter - (now - 3600)) < 10);
        assertEquals(cert.validBefore - cert.validAfter, 3600 + 12 * 3600);
        assertEquals(cert.critical.toString(),
                "{force-command=uptime, source-address=10.0.0.0/8,10.1.2.3/32,::1/128}");

        // no forwarding or user rc file if the certificate is limited to a command

        assertEquals(new ArrayList<>(cert.extensions.keySet()), List.of("permit-pty"));
        assertEquals(cert.signatureType, "ecdsa-sha2-nistp384");
        assertSigned(cert, keys.get("user-ca"), "SHA384withECDSA");
        assertEquals(signer.getSignerCertificate("user", null),
                "ecdsa-sha2-nistp384 " + Base64.getEncoder().encodeToString(cert.caKey) + "\n");

        JsonNode keyId = new ObjectMapper().readTree(cert.keyId);
        assertEquals(keyId.get("transID").asText().length(), 10);
        assertEquals(cert.keyId.replaceFirst("\"transID\":\"[0-9a-f]+\"", "\"transID\":\"\""),
                "{\"prins\":[\"joe\",\"jane\"],\"transID\":\"\",\"reqUser\":\"sports.api\",\"reqIP\":\"10.1.2.3\","
                + "\"reqHost\":\"10.1.2.3\",\"isFirefighter\":false,\"isHWKey\":false,\"isHeadless\":false,"
                + "\"isNonce\":false,\"usage\":0,\"touchPolicy\":1,\"ver\":1}");

        // two certificates never share the serial number

        assertNotEquals(parse(issue(signer, principal, request), 2).serial, cert.serial);
    }

    @Test
    public void testUserCertificateWithoutOptions() throws Exception {
        allow("ssh.admin:aws.ssh_user.joe");
        System.setProperty(SSHConsts.PROP_USER_CERT_EXPIRY_MINS, "60");
        SSHCertRequest request = request("user", "joe");
        request.getCertRequestData().setSources(Collections.emptyList()).setCommand("").setTouchPublicKey("");
        request.getCertRequestMeta().setOrigin("host1.example.com").setRequestor(null);
        Cert cert = parse(issue(signer(), principal, request), 2);
        assertTrue(cert.critical.isEmpty());
        assertEquals(new ArrayList<>(cert.extensions.keySet()), List.of("permit-X11-forwarding",
                "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc"));

        // the sources do not change the extensions

        request.getCertRequestData().setSources(List.of("10.1.2.3"));
        assertEquals(parse(issue(signer(), principal, request), 2).extensions, cert.extensions);
        assertEquals(cert.validBefore - cert.validAfter, 3600 + 3600);
        assertTrue(cert.keyId.contains("\"reqUser\":\"sports.api\",\"reqIP\":\"\",\"reqHost\":\"host1.example.com\""));
    }

    @Test
    public void testUserAuthorization() throws Exception {
        CrypkiSSHSigner signer = signer();
        allow("ssh.admin:aws.ssh_user.joe");
        assertRejected(403, "ssh_user.root", () -> issue(signer, principal, request("user", "joe", "root")));
        assertRejected(403, "authenticated principal", () -> issue(signer, null, request("user", "joe")));

        System.setProperty(SSHConsts.PROP_AUTHZ_RESOURCE_PREFIX, "");
        CrypkiSSHSigner noPrefix = signer();
        assertRejected(403, "ssh.admin:ssh_user.joe", () -> issue(noPrefix, principal, request("user", "joe")));
        allow("ssh.admin:ssh_user.joe");
        parse(issue(noPrefix, principal, request("user", "joe")), 2);

        noPrefix.setAuthorizer(null);
        assertServerError("Authorizer not set", () -> issue(noPrefix, principal, request("user", "joe")));
    }

    @Test
    public void testHostCertificateForInstance() throws Exception {
        System.setProperty(SSHConsts.PROP_HOST_KEY_ID_SUFFIX, ". Example");
        CrypkiSSHSigner signer = signer();
        SSHCertRequest request = request("host", "host1.example.com", "10.1.2.3");
        request.getCertRequestData().setCommand("ignored").setSources(List.of("ignored"));
        request.getCertRequestMeta().setRequestor("weather.api");
        SSHCertRecord record = new SSHCertRecord();
        record.setService("sports.api");
        Cert cert = parse(signer.generateCertificate(null, request, record, "host", "tenant")
                .getCertificates().get(0).getCertificate(), 2);
        assertEquals(cert.certType, 2);
        assertEquals(cert.principals, List.of("host1.example.com", "10.1.2.3"));
        assertEquals(cert.validBefore - cert.validAfter, 3600 + 7 * 24 * 3600);
        assertTrue(cert.critical.isEmpty());
        assertTrue(cert.extensions.isEmpty());
        assertSigned(cert, keys.get("tenant-ca"), "SHA256withECDSA");
        assertEquals(cert.keyId.replaceFirst("crTime=\\d{8}T\\d{6}", "crTime=")
                        .replaceFirst("transID=\\d{13}", "transID="),
                "prins=host1.example.com,10.1.2.3, crTime=, host=10.1.2.3, reqU=sports.api, "
                + "reqIP=10.1.2.3, transID=, isHWKey=false, touchPolicy=0, isFirefighter=false, "
                + "isHeadless=true. Example");
        Mockito.verifyNoInteractions(authorizer);

        // the values set by the client are not used

        request.getCertRequestMeta().setTransId("5678").setKeyIdPrincipals(List.of("api.sports.example.com"));
        cert = parse(issue(signer, null, request), 2);
        assertTrue(cert.keyId.startsWith("prins=host1.example.com,10.1.2.3, "));
        assertTrue(cert.keyId.matches(".*transID=\\d{13}, .*"));
        assertSigned(cert, keys.get("host-ca"), "SHA384withECDSA");

        assertRejected(400, "Wildcards", () -> issue(signer, null, request("host", "*.example.com")));
    }

    @Test
    public void testHostAuthorization() throws Exception {
        CrypkiSSHSigner signer = signer();
        SSHCertRequest request = request("host", "host1.example.com", "i-1234", "10.1.2.3");
        assertRejected(403, "no SSH certificate record", () -> issue(signer, principal, request));

        SSHCertRecord record = new SSHCertRecord();
        assertRejected(403, "no SSH certificate record",
                () -> signer.generateCertificate(principal, request, record, null, null));

        record.setService("sports.api");
        record.setInstanceId("i-1234");
        record.setPrivateIP("10.1.2.3");
        assertRejected(403, "SSH principal not valid",
                () -> signer.generateCertificate(principal, request, record, null, null));

        // the instance id is only valid if it is one of the validated principals

        allow("sports:aws.ssh_host.api");
        record.setPrincipals("host2.example.com,host1.example.com");
        assertRejected(403, "SSH principal not valid",
                () -> signer.generateCertificate(principal, request, record, null, null));

        Mockito.reset(authorizer);
        record.setPrincipals("host2.example.com,host1.example.com,i-1234");
        assertRejected(403, "sports:aws.ssh_host.api",
                () -> signer.generateCertificate(principal, request, record, null, null));

        allow("sports:aws.ssh_host.api");
        parse(signer.generateCertificate(principal, request, record, null, null)
                .getCertificates().get(0).getCertificate(), 2);

        for (String service : List.of("weather.api", "invalid")) {
            record.setService(service);
            assertRejected(403, "another domain",
                    () -> signer.generateCertificate(principal, request, record, null, null));
        }
    }

    public static class RewritingAuthorizer implements SSHRequestAuthorizer {
        @Override
        public SSHCertRequest authorizeUser(Authorizer authorizer, Principal principal, SSHCertRequest request) {
            return new SSHCertRequest().setCertRequestMeta(request.getCertRequestMeta())
                    .setCertRequestData(new SSHCertRequestData()
                            .setPublicKey(request.getCertRequestData().getPublicKey())
                            .setPrincipals(request.getCertRequestData().getPrincipals().get(0).equals("none")
                                    ? null : List.of(principal.getFullName())));
        }

        @Override
        public SSHCertRequest authorizeHost(Authorizer authorizer, Principal principal, SSHCertRequest request,
                SSHCertRecord record) {
            return request;
        }
    }

    @Test
    public void testCustomRequestAuthorizer() throws Exception {
        System.setProperty(SSHConsts.PROP_REQUEST_AUTHORIZER_CLASS, RewritingAuthorizer.class.getName());
        CrypkiSSHSigner signer = signer();
        assertEquals(parse(issue(signer, principal, request("user", "joe")), 2).principals, List.of("sports.api"));

        // the changed request is validated again

        assertRejected(400, "No SSH principals", () -> issue(signer, principal, request("user", "none")));

        System.setProperty(SSHConsts.PROP_REQUEST_AUTHORIZER_CLASS, "unknown.class");
        expectThrows(CrypkiException.class, this::signer);
    }

    @Test
    public void testInvalidRequests() throws Exception {
        CrypkiSSHSigner signer = signer();
        assertRejected(400, "data and meta", () -> issue(signer, null, new SSHCertRequest().setCsr("{}")));
        assertRejected(400, "data and meta", () -> issue(signer, null, request("host", "a").setCertRequestMeta(null)));
        assertRejected(400, "No SSH principals", () -> issue(signer, null, request("host")));
        SSHCertRequest noPrincipals = request("host");
        noPrincipals.getCertRequestData().setPrincipals(null);
        assertRejected(400, "No SSH principals", () -> issue(signer, null, noPrincipals));
        for (String name : new String[]{null, "", "a b", "a,b", "a\nb", "\u00e9"}) {
            assertRejected(400, "Invalid SSH principal", () -> issue(signer, null, request("host", name)));
        }
        SSHCertRequest touch = request("user", "joe");
        touch.getCertRequestData().setTouchPublicKey(subjectKey);
        assertRejected(400, "touch", () -> issue(signer, principal, touch));
        assertRejected(400, "Unknown", () -> issue(signer, null, request("other", "a")));
        assertRejected(400, "mismatch",
                () -> signer.generateCertificate(principal, request("host", "a"), null, "user", null));
        assertRejected(400, "signer key id unknown",
                () -> signer.generateCertificate(null, request("host", "a"), null, null, "unknown"));
        assertRejected(400, "No SSH user key", () -> signer.getSignerCertificate("user", "tenant"));
        assertRejected(400, "No SSH other key", () -> signer.getSignerCertificate("other", null));
        assertRejected(500, "SSH certificate", () -> issue(signer, null, null));

        SSHCertificateMinter minter = new SSHCertificateMinter();
        for (List<String> principals : Arrays.asList(null, List.<String>of())) {
            expectThrows(CrypkiException.class, () -> minter.mintHost(null, subjectKey, "id", principals, 60));
        }
    }

    @Test
    public void testInvalidExpiry() {
        for (String value : List.of("0", "-1", "abc", "99999999")) {
            System.setProperty(SSHConsts.PROP_USER_CERT_EXPIRY_MINS, value);
            expectThrows(CrypkiException.class, this::signer);
        }
    }

    @DataProvider
    public Object[][] sources() {
        return new Object[][]{
            {"10.0.0.1/8", null}, {"10.0.0.0/33", null}, {"10.0.0.0/", null}, {"10.0.0.0/a", null},
            {"300.1.1.1", null}, {"host.example.com", null}, {"abcd", null}, {"1:2", null}, {"", null},
            {null, null}, {"::ffff:10.1.1.1", null}, {"2001:db8::1/32", null},
            {"2001:db8::/32", "2001:db8::/32"}, {"0.0.0.0/0", "0.0.0.0/0"}, {"10.1.1.1/32", "10.1.1.1/32"}
        };
    }

    @Test(dataProvider = "sources")
    public void testSourceAddress(String source, String expected) {
        List<String> sources = Collections.singletonList(source);
        if (expected != null) {
            assertEquals(SSHSourceAddress.toOption(sources), expected);
        } else {
            assertEquals(expectThrows(CrypkiException.class, () -> SSHSourceAddress.toOption(sources)).getCode(), 400);
        }
    }

    @Test
    public void testSourceAddressIsNeverResolved() {
        // InetAddress only parses a value as an IPv6 literal, and never as a host
        // name, if it has a colon and starts with a hex digit or a colon
        for (String value : List.of(".a:1", "..:", "g:1", "abcd", "")) {
            assertFalse(SSHSourceAddress.IPV6.matcher(value).matches(), value);
        }
        for (String value : List.of("::", "::1", "a:1", "a.b:1", "2001:DB8::1", "::ffff:10.1.1.1")) {
            assertTrue(SSHSourceAddress.IPV6.matcher(value).matches(), value);
        }
    }

    @Test
    public void testSubjectKeyTypes() throws Exception {
        CrypkiSSHSigner signer = signer();
        java.security.interfaces.RSAPublicKey rsa = (java.security.interfaces.RSAPublicKey) rsaKey(2048).getPublic();
        byte[] ed25519 = new byte[32];
        byte[] app = bytes("ssh:");
        KeyPair p256 = ecKey("secp256r1");
        Object[][] valid = {
            {key("ssh-rsa", rsa.getPublicExponent().toByteArray(), rsa.getModulus().toByteArray()), 2,
                "ssh-rsa-cert-v01@openssh.com"},
            {key("ssh-ed25519", ed25519), 1, "ssh-ed25519-cert-v01@openssh.com"},
            {ecPublicKey("nistp384", ecKey("secp384r1")), 2, "ecdsa-sha2-nistp384-cert-v01@openssh.com"},
            {ecPublicKey("nistp521", ecKey("secp521r1")), 2, "ecdsa-sha2-nistp521-cert-v01@openssh.com"},
            {key("sk-ssh-ed25519@openssh.com", ed25519, app), 2, "sk-ssh-ed25519-cert-v01@openssh.com"},
            {key("sk-ecdsa-sha2-nistp256@openssh.com", bytes("nistp256"), point(p256), app), 3,
                "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"}
        };
        for (Object[] entry : valid) {
            subjectKey = (String) entry[0];
            Cert cert = parse(issue(signer, null, request("host", "a")), (Integer) entry[1]);
            assertEquals(cert.type, entry[2]);
            assertSigned(cert, keys.get("host-ca"), "SHA384withECDSA");
        }

        byte[] offCurve = point(p256);
        offCurve[64] ^= 1;
        byte[] e = {1, 0, 1};
        byte[] modulus = rsa.getModulus().toByteArray();
        String[] invalid = {
            null, "", "ssh-rsa", "ssh-dss AAAA", "ssh-ed25519 !!!", "ssh-ed25519 AAAA",
            "ssh-rsa " + key("ssh-ed25519", ed25519).split(" ")[1],
            key("ssh-ed25519", new byte[31]), key("ssh-ed25519", ed25519, app),
            key("sk-ssh-ed25519@openssh.com", ed25519, new byte[0]), key("sk-ssh-ed25519@openssh.com", ed25519),
            key("ssh-rsa", e, BigInteger.ONE.shiftLeft(1023).toByteArray()),
            key("ssh-rsa", e, BigInteger.ONE.shiftLeft(16384).toByteArray()),
            key("ssh-rsa", e, rsa.getModulus().negate().toByteArray()),
            key("ssh-rsa", new byte[]{1}, modulus), key("ssh-rsa", new byte[]{4}, modulus),
            key("ecdsa-sha2-nistp256", bytes("nistp384"), point(p256)),
            key("ecdsa-sha2-nistp256", bytes("nistp256"), new byte[0]),
            key("ecdsa-sha2-nistp256", bytes("nistp256"), new byte[]{0}),
            key("ecdsa-sha2-nistp256", bytes("nistp256"), offCurve),
            "ssh-ed25519 " + Base64.getEncoder().encodeToString(new byte[]{-1, -1, -1, -1})
        };
        for (String value : invalid) {
            CrypkiException ex = expectThrows(CrypkiException.class, () -> SSHPublicKey.parse(value));
            assertEquals(ex.getCode(), 400);
        }
    }

    @Test
    public void testCaKeyTypes() throws Exception {
        keys.put("host-ca", rsaKey(2048));
        Cert cert = parse(issue(signer(), null, request("host", "a")), 2);
        assertEquals(cert.signatureType, "rsa-sha2-256");
        assertSigned(cert, keys.get("host-ca"), "SHA256withRSA");
        assertTrue(signer().getSignerCertificate("host", null).startsWith("ssh-rsa "));

        algorithms.put("host-ca", "SHA512withRSA");
        cert = parse(issue(signer(), null, request("host", "a")), 2);
        assertEquals(cert.signatureType, "rsa-sha2-512");
        assertSigned(cert, keys.get("host-ca"), "SHA512withRSA");

        algorithms.put("host-ca", "SHA256withRSAandMGF1");
        assertNotCreated("unsupported algorithm");

        keys.put("host-ca", ecKey("secp521r1"));
        algorithms.put("host-ca", "SHA512withECDSA");
        assertSigned(parse(issue(signer(), null, request("host", "a")), 2), keys.get("host-ca"), "SHA512withECDSA");
        algorithms.put("host-ca", "SHA256withECDSA");
        assertNotCreated("unsupported algorithm");

        algorithms.clear();
        keys.put("host-ca", ecKey("secp256k1"));
        assertNotCreated("unsupported type");
        keys.put("host-ca", KeyPairGenerator.getInstance("Ed25519").generateKeyPair());
        assertNotCreated("unsupported type");
        keys.remove("host-ca");
        assertNotCreated("Unable to load");

        // every mapped key is checked and not just the default one

        keys.put("host-ca", ecKey("secp384r1"));
        signer();
        keys.put("tenant-ca", ecKey("secp256k1"));
        assertNotCreated("tenant-ca has unsupported type");
    }

    @Test
    public void testKmsBackend() throws Exception {
        KeyPair ca = ecKey("secp384r1");
        KmsClient kms = Mockito.mock(KmsClient.class);
        Mockito.when(kms.getPublicKey("host-ca")).thenReturn(ca.getPublic());
        Mockito.when(kms.getSigningAlgorithm("host-ca")).thenReturn("SHA384withECDSA");
        Mockito.when(kms.sign(Mockito.eq("host-ca"), Mockito.any(), Mockito.eq("SHA384withECDSA")))
                .thenAnswer(call -> sign(ca, call.getArgument(1), "SHA384withECDSA"))
                .thenReturn(sign(ca, new byte[]{1}, "SHA384withECDSA"))
                .thenReturn(new byte[]{1})
                .thenThrow(new CrypkiException("denied"));
        CrypkiSSHSigner signer = new CrypkiSSHSigner(SSHKeyClient.fromKms(kms),
                keyMap("{\"host\":{\"default\":\"host-ca\"}}"));
        Mockito.verify(kms).getPublicKey("host-ca");
        assertSigned(parse(issue(signer, null, request("host", "a")), 2), ca, "SHA384withECDSA");

        // a signature that is not from the configured key is never returned

        assertServerError("does not match SSH CA key host-ca", () -> issue(signer, null, request("host", "a")));
        assertServerError("SSH signing failed for key host-ca", () -> issue(signer, null, request("host", "a")));
        assertServerError("denied", () -> issue(signer, null, request("host", "a")));
        Mockito.verify(kms, Mockito.times(1)).getPublicKey("host-ca");
        Mockito.verify(kms, Mockito.never()).getCaCertificate(Mockito.any());
    }

    @Test
    public void testKeyMap() throws Exception {
        assertEquals(new ArrayList<>(keyMap(DEFAULT_MAP).getKeyIds()), List.of("host-ca", "tenant-ca", "user-ca"));
        for (String json : List.of("{}", "{\"host\":{}}", "{\"other\":{\"default\":\"a\"}}",
                "{\"host\":{\"default\":\" \"}}", "{\"host\":{\"default\":{}}}", "not-json")) {
            expectThrows(CrypkiException.class, () -> keyMap(json));
        }
        System.clearProperty(SSHConsts.PROP_KEY_MAP_PATH);
        expectThrows(CrypkiException.class, SSHKeyMap::fromProperties);
    }
}
