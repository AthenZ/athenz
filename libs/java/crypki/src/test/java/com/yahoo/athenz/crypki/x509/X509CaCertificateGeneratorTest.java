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
package com.yahoo.athenz.crypki.x509;

import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.crypki.CrypkiException;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

public class X509CaCertificateGeneratorTest {

    private static final Provider BC = new BouncyCastleProvider();
    private static final Instant NOW = Instant.ofEpochSecond(1_800_000_000L);

    private static KeyPair keyPair(String algorithm) throws Exception {
        if (algorithm.startsWith("EC-")) {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec(algorithm.substring(3)));
            return gen.generateKeyPair();
        }
        if ("RSA".equals(algorithm)) {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            return gen.generateKeyPair();
        }
        return KeyPairGenerator.getInstance(algorithm, BC).generateKeyPair();
    }

    private static X509CertificateHolder generate(X509CaConfig config, KeyPair kp, Provider provider,
            String uri) throws Exception {
        String pem = X509CaCertificateGenerator.generate(config, kp.getPrivate(), provider, kp.getPublic(),
                uri, NOW, null);
        return new X509CertificateHolder(Crypto.loadX509Certificate(pem).getEncoded());
    }

    private static int keyUsageBits(X509CertificateHolder holder) {
        return KeyUsage.fromExtensions(holder.getExtensions()).getBytes()[0] & 0xff;
    }

    @Test
    public void testDefaultsAndGoCompatibleLayout() throws Exception {
        KeyPair kp = keyPair("RSA");
        X509CaConfig config = new X509CaConfig();
        X509CertificateHolder holder = generate(config, kp, null, "spiffe://athenz/ca");

        // subject defaults and Go pkix.Name order
        RDN[] rdns = holder.getSubject().getRDNs();
        assertEquals(rdns.length, 4);
        assertEquals(rdns[0].getFirst().getType(), BCStyle.C);
        assertEquals(rdns[1].getFirst().getType(), BCStyle.O);
        assertEquals(rdns[2].getFirst().getType(), BCStyle.OU);
        assertEquals(rdns[3].getFirst().getType(), BCStyle.CN);
        assertEquals(holder.getSubject().toString(),
                "C=ZZ,O=CompanyName,OU=OrganizationUnitName,CN=www.example.com");
        assertTrue(rdns[3].getFirst().getValue() instanceof DERPrintableString);
        assertEquals(holder.getIssuer(), holder.getSubject());

        // validity: backdated one hour, default two years from now
        assertEquals(holder.getNotBefore().toInstant(), NOW.minusSeconds(3600));
        assertEquals(holder.getNotAfter().toInstant(), NOW.plusSeconds(730L * 24 * 3600));
        assertTrue(holder.getSerialNumber().bitLength() <= 128);
        assertTrue(holder.getSerialNumber().signum() >= 0);

        // extension order and criticality as Go marshals them
        List<ASN1ObjectIdentifier> oids = Arrays.asList(holder.getExtensions().getExtensionOIDs());
        assertEquals(oids, Arrays.asList(Extension.keyUsage, Extension.basicConstraints,
                Extension.subjectKeyIdentifier, Extension.subjectAlternativeName));
        assertTrue(holder.getExtension(Extension.keyUsage).isCritical());
        assertTrue(holder.getExtension(Extension.basicConstraints).isCritical());
        assertFalse(holder.getExtension(Extension.subjectKeyIdentifier).isCritical());
        assertFalse(holder.getExtension(Extension.subjectAlternativeName).isCritical());
        assertNull(holder.getExtension(Extension.authorityKeyIdentifier));

        BasicConstraints bc = BasicConstraints.fromExtensions(holder.getExtensions());
        assertTrue(bc.isCA());
        assertNull(bc.getPathLenConstraint());
        assertEquals(keyUsageBits(holder), KeyUsage.keyCertSign | KeyUsage.keyEncipherment
                | KeyUsage.digitalSignature | KeyUsage.cRLSign);

        // SKID: SHA-1 of the subjectPublicKey bit string
        byte[] expectedSkid = MessageDigest.getInstance("SHA-1").digest(
                holder.getSubjectPublicKeyInfo().getPublicKeyData().getBytes());
        assertEquals(ASN1OctetString.getInstance(holder.getExtension(Extension.subjectKeyIdentifier)
                .getParsedValue()).getOctets(), expectedSkid);

        GeneralName[] sans = GeneralNames.fromExtensions(holder.getExtensions(),
                Extension.subjectAlternativeName).getNames();
        assertEquals(sans.length, 1);
        assertEquals(sans[0].getTagNo(), GeneralName.uniformResourceIdentifier);
        assertEquals(sans[0].getName().toString(), "spiffe://athenz/ca");

        assertEquals(holder.getSignatureAlgorithm().getAlgorithm().getId(), "1.2.840.113549.1.1.11");
    }

    @Test
    public void testConfiguredSubjectAndNoSan() throws Exception {
        KeyPair kp = keyPair("EC-secp384r1");
        X509CaConfig config = new X509CaConfig().setCountry("US").setState("CA").setLocality("Sunnyvale")
                .setOrganization("Athenz").setOrganizationalUnit("Security").setCommonName("Ünicode CA")
                .setValidityPeriod(3600).setSignatureAlgo(X509CaCertificateGenerator.ECDSA_WITH_SHA384);
        X509CertificateHolder holder = generate(config, kp, null, null);
        RDN[] rdns = holder.getSubject().getRDNs();
        assertEquals(rdns.length, 6);
        assertEquals(rdns[1].getFirst().getType(), BCStyle.ST);
        assertEquals(rdns[2].getFirst().getType(), BCStyle.L);
        assertTrue(rdns[5].getFirst().getValue() instanceof DERUTF8String);
        assertNull(holder.getExtension(Extension.subjectAlternativeName));
        assertEquals(holder.getNotAfter().toInstant(), NOW.plusSeconds(3600));
        assertEquals(holder.getSignatureAlgorithm().getAlgorithm().getId(), "1.2.840.10045.4.3.3");
        assertEquals(X509CaCertificateGenerator.generate(new X509CaConfig(), kp.getPrivate(), null,
                kp.getPublic(), "", NOW, null).isEmpty(), false);
    }

    @Test
    public void testMlDsaParameterSets() throws Exception {
        for (String paramSet : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
            KeyPair kp = keyPair(paramSet);
            X509CertificateHolder holder = generate(new X509CaConfig(), kp, BC, null);
            assertEquals(keyUsageBits(holder), KeyUsage.keyCertSign | KeyUsage.digitalSignature
                    | KeyUsage.cRLSign);
            assertEquals(holder.getSignatureAlgorithm().getAlgorithm(),
                    holder.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm());
        }
    }

    @Test
    public void testMlDsaGenericProviderName() throws Exception {
        // HSM style provider: only the generic ML-DSA signature name and a generic public key name
        KeyPair kp = keyPair("ML-DSA-65");
        Provider generic = new Provider("GenericMlDsa", "1.0", "test") {
            {
                put("Signature.ML-DSA", BC.getService("Signature", "ML-DSA-65").getClassName());
            }
        };
        PublicKey genericPublic = genericKey(kp.getPublic());
        String pem = X509CaCertificateGenerator.generate(new X509CaConfig(), kp.getPrivate(), generic,
                genericPublic, null, NOW, null);
        X509Certificate cert = Crypto.loadX509Certificate(pem);
        assertEquals(new X509CertificateHolder(cert.getEncoded()).getSignatureAlgorithm().getAlgorithm(),
                SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()).getAlgorithm().getAlgorithm());
    }

    private static PublicKey genericKey(PublicKey key) {
        return new PublicKey() {
            @Override
            public String getAlgorithm() {
                return "ML-DSA";
            }

            @Override
            public String getFormat() {
                return "X.509";
            }

            @Override
            public byte[] getEncoded() {
                return key.getEncoded();
            }
        };
    }

    @Test
    public void testSignatureMismatchAndSignerFailures() throws Exception {
        KeyPair kp = keyPair("EC-secp256r1");
        KeyPair other = keyPair("EC-secp256r1");
        CrypkiException ex = expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.generate(
                new X509CaConfig(), other.getPrivate(), null, kp.getPublic(), null, NOW, null));
        assertTrue(ex.getMessage().contains("does not verify"));

        KeyPair rsa = keyPair("RSA");
        ex = expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.generate(
                new X509CaConfig(), rsa.getPrivate(), null, kp.getPublic(), null, NOW, null));
        assertTrue(ex.getMessage().contains("Unable to create SHA256withECDSA signer"));

        ex = expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.contentSigner(
                "ML-DSA-65", rsa.getPrivate(), BC));
        assertTrue(ex.getMessage().contains("with provider BC"));

        X509CaCertificateGenerator.JcaSignatureContentSigner uninitialized =
                new X509CaCertificateGenerator.JcaSignatureContentSigner(
                        new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.2.840.10045.4.3.2")),
                        Signature.getInstance("SHA256withECDSA"));
        expectThrows(CrypkiException.class, uninitialized::getSignature);
    }

    @Test
    public void testUnexpectedFailureIsWrapped() throws Exception {
        KeyPair kp = keyPair("EC-secp256r1");
        try (MockedStatic<Crypto> crypto = Mockito.mockStatic(Crypto.class, Mockito.CALLS_REAL_METHODS)) {
            crypto.when(() -> Crypto.convertToPEMFormat(Mockito.any(X509Certificate.class)))
                    .thenThrow(new IllegalStateException("boom"));
            CrypkiException ex = expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.generate(
                    new X509CaConfig(), kp.getPrivate(), null, kp.getPublic(), null, NOW, null));
            assertTrue(ex.getMessage().contains("boom"));
        }
    }

    @Test
    public void testSignatureAlgorithmMapping() throws Exception {
        PublicKey rsa = keyPair("RSA").getPublic();
        PublicKey ec = keyPair("EC-secp256r1").getPublic();
        PublicKey mlDsa = keyPair("ML-DSA-44").getPublic();
        assertEquals(X509CaCertificateGenerator.signatureAlgorithm(rsa, 0), "SHA256withRSA");
        assertEquals(X509CaCertificateGenerator.signatureAlgorithm(rsa, 4), "SHA256withRSA");
        assertEquals(X509CaCertificateGenerator.signatureAlgorithm(rsa, 5), "SHA384withRSA");
        assertEquals(X509CaCertificateGenerator.signatureAlgorithm(rsa, 6), "SHA512withRSA");
        assertEquals(X509CaCertificateGenerator.signatureAlgorithm(ec, 0), "SHA256withECDSA");
        assertEquals(X509CaCertificateGenerator.signatureAlgorithm(ec, 10), "SHA256withECDSA");
        assertEquals(X509CaCertificateGenerator.signatureAlgorithm(ec, 12), "SHA512withECDSA");
        assertEquals(X509CaCertificateGenerator.signatureAlgorithm(genericKeyNamed(ec, "ECDSA"), 11),
                "SHA384withECDSA");
        assertEquals(X509CaCertificateGenerator.signatureAlgorithm(mlDsa, 0), "ML-DSA-44");

        expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.signatureAlgorithm(rsa, 10));
        expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.signatureAlgorithm(ec, 4));
        expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.signatureAlgorithm(rsa, 13));
        expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.signatureAlgorithm(mlDsa, 4));
        PublicKey ed = keyPair("Ed25519").getPublic();
        expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.signatureAlgorithm(ed, 0));
    }

    private static PublicKey genericKeyNamed(PublicKey key, String name) {
        return new PublicKey() {
            @Override
            public String getAlgorithm() {
                return name;
            }

            @Override
            public String getFormat() {
                return "X.509";
            }

            @Override
            public byte[] getEncoded() {
                return key.getEncoded();
            }
        };
    }

    @Test
    public void testNormalizePublicKey() throws Exception {
        PublicKey mlDsa = keyPair("ML-DSA-87").getPublic();
        assertEquals(X509CaCertificateGenerator.normalizePublicKey(genericKey(mlDsa)).getAlgorithm(),
                "ML-DSA-87");

        PublicKey garbage = new PublicKey() {
            @Override
            public String getAlgorithm() {
                return "X";
            }

            @Override
            public String getFormat() {
                return "X.509";
            }

            @Override
            public byte[] getEncoded() {
                return new byte[]{1, 2, 3};
            }
        };
        CrypkiException ex = expectThrows(CrypkiException.class,
                () -> X509CaCertificateGenerator.normalizePublicKey(garbage));
        assertTrue(ex.getMessage().startsWith("Unable to parse CA public key"));

        byte[] unknownSpki = new SubjectPublicKeyInfo(new AlgorithmIdentifier(
                new ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1")), new byte[]{1, 2, 3}).getEncoded();
        PublicKey unknown = new PublicKey() {
            @Override
            public String getAlgorithm() {
                return "Unknown";
            }

            @Override
            public String getFormat() {
                return "X.509";
            }

            @Override
            public byte[] getEncoded() {
                return unknownSpki;
            }
        };
        ex = expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.normalizePublicKey(unknown));
        assertTrue(ex.getMessage().contains("Unsupported CA public key algorithm: Unknown"));
    }

    @Test
    public void testSubjectKeyIdSchemes() throws Exception {
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(keyPair("EC-secp256r1").getPublic()
                .getEncoded());
        byte[] keyBits = spki.getPublicKeyData().getBytes();
        byte[] sha1 = MessageDigest.getInstance("SHA-1").digest(keyBits);
        byte[] sha256 = Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(keyBits), 20);

        assertEquals(X509CaCertificateGenerator.subjectKeyId(spki, null), sha1);
        assertEquals(X509CaCertificateGenerator.subjectKeyId(spki, "  "), sha1);
        assertEquals(X509CaCertificateGenerator.subjectKeyId(spki, "HASH: SHA1 "), sha1);
        assertEquals(X509CaCertificateGenerator.subjectKeyId(spki, "hash:sha256"), sha256);
        assertEquals(X509CaCertificateGenerator.subjectKeyId(spki, "hex:01:ab-CD 0f"),
                new byte[]{1, (byte) 0xab, (byte) 0xcd, 0x0f});
        assertEquals(X509CaCertificateGenerator.subjectKeyId(spki, "text:a:b "),
                "a:b ".getBytes(StandardCharsets.UTF_8));

        for (String bad : new String[]{"sha1", "hash:md5", "hex:", "hex:abc", "hex:zz", "text:", "raw:01"}) {
            expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.subjectKeyId(spki, bad));
        }
    }

    @Test
    public void testShortSubjectKeyIdWarns() throws Exception {
        KeyPair kp = keyPair("EC-secp256r1");
        List<String> warnings = new ArrayList<>();
        String pem = X509CaCertificateGenerator.generate(new X509CaConfig().setSubjectKeyId("hex:0102"),
                kp.getPrivate(), null, kp.getPublic(), null, NOW, warnings::add);
        assertEquals(warnings.size(), 1);
        assertTrue(warnings.get(0).contains("is 2 bytes"));
        X509CertificateHolder holder = new X509CertificateHolder(Crypto.loadX509Certificate(pem).getEncoded());
        assertEquals(ASN1OctetString.getInstance(holder.getExtension(Extension.subjectKeyIdentifier)
                .getParsedValue()).getOctets(), new byte[]{1, 2});
        // a short key id without a log consumer is accepted silently
        assertNotNull(X509CaCertificateGenerator.generate(new X509CaConfig().setSubjectKeyId("hex:0102"),
                kp.getPrivate(), null, kp.getPublic(), null, NOW, null));
        // a 20-byte key id does not warn
        warnings.clear();
        X509CaCertificateGenerator.generate(new X509CaConfig(), kp.getPrivate(), null, kp.getPublic(),
                null, NOW, warnings::add);
        assertTrue(warnings.isEmpty());
    }

    @Test
    public void testInvalidUri() throws Exception {
        KeyPair kp = keyPair("EC-secp256r1");
        CrypkiException ex = expectThrows(CrypkiException.class, () -> X509CaCertificateGenerator.generate(
                new X509CaConfig(), kp.getPrivate(), null, kp.getPublic(), "bad uri", NOW, null));
        assertTrue(ex.getMessage().startsWith("Invalid SAN URI"));
    }

    @Test
    public void testIsPrintable() {
        assertTrue(X509CaCertificateGenerator.isPrintable("Az09 '()+,-./:=?*&"));
        assertFalse(X509CaCertificateGenerator.isPrintable("a@b"));
        assertFalse(X509CaCertificateGenerator.isPrintable("a_b"));
        assertFalse(X509CaCertificateGenerator.isPrintable("é"));
        assertFalse(X509CaCertificateGenerator.isPrintable("{"));
        assertFalse(X509CaCertificateGenerator.isPrintable("`"));
        assertFalse(X509CaCertificateGenerator.isPrintable("["));
    }

    @Test
    public void testSubjectSkipsEmptyValues() {
        X500Name name = X509CaCertificateGenerator.subject(new X509CaConfig().setCountry("US").setState(""));
        assertEquals(name.getRDNs().length, 1);
    }

    @Test
    public void testInvalidReason() throws Exception {
        KeyPair kp = keyPair("EC-secp256r1");
        X509Certificate cert = Crypto.loadX509Certificate(X509CaCertificateGenerator.generate(
                new X509CaConfig().setValidityPeriod(7200), kp.getPrivate(), null, kp.getPublic(),
                null, NOW, null));
        assertNull(X509CaCertificateGenerator.invalidReason(cert, NOW));
        assertNotNull(X509CaCertificateGenerator.invalidReason(cert, NOW.plusSeconds(7201)));
        assertTrue(X509CaCertificateGenerator.invalidReason(cert, NOW.minusSeconds(3601))
                .startsWith("invalid x509 CA certificate: valid between"));
    }

    @Test
    public void testConfigLoad() throws Exception {
        Path dir = Files.createTempDirectory("ca-config");
        Path file = dir.resolve("ca.json");
        Files.writeString(file, "{\"country\":\"US\",\"State\":\"CA\",\"Locality\":\"L\",\"Organization\":\"O\","
                + "\"OrganizationalUnit\":\"OU\",\"CommonName\":\"CN\",\"ValidityPeriod\":100,"
                + "\"SubjectKeyId\":\"hash:sha256\",\"SignatureAlgo\":10,\"KeyLabel\":\"label\","
                + "\"UserPinPath\":\"/pin\"}");
        X509CaConfig config = X509CaConfig.load(file).loadDefaults();
        assertEquals(config.getCountry(), "US");
        assertEquals(config.getState(), "CA");
        assertEquals(config.getLocality(), "L");
        assertEquals(config.getOrganization(), "O");
        assertEquals(config.getOrganizationalUnit(), "OU");
        assertEquals(config.getCommonName(), "CN");
        assertEquals(config.getValidityPeriod(), 100);
        assertEquals(config.getSubjectKeyId(), "hash:sha256");
        assertEquals(config.getSignatureAlgo(), 10);
        assertEquals(config.getKeyLabel(), "label");
        assertEquals(config.getUserPinPath(), "/pin");

        X509CaConfig set = new X509CaConfig().setKeyLabel("k").setUserPinPath("p");
        assertEquals(set.getKeyLabel(), "k");
        assertEquals(set.getUserPinPath(), "p");

        Files.writeString(file, "{\"KeyLabel\":\"label\",\"SlotNumber\":1}");
        CrypkiException ex = expectThrows(CrypkiException.class, () -> X509CaConfig.load(file));
        assertTrue(ex.getMessage().contains("SlotNumber"));
        expectThrows(CrypkiException.class, () -> X509CaConfig.load(dir.resolve("missing.json")));

        X509CaConfig defaults = new X509CaConfig().setValidityPeriod(-5).loadDefaults();
        assertEquals(defaults.getValidityPeriod(), X509CaConfig.DEFAULT_VALIDITY_PERIOD);
        assertEquals(defaults.getSubjectKeyId(), "hash:sha1");
    }
}
