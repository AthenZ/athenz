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
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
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
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.jcajce.io.OutputStreamFactory;
import org.bouncycastle.jce.X509KeyUsage;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

import java.io.OutputStream;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

/**
 * Java port of Go crypki {@code x509cert.GenCACert}: builds a self-signed CA
 * certificate for a key that may live in an HSM. The private key is only
 * used through the given JCA provider. ML-DSA is supported in addition to
 * RSA and EC; for ML-DSA the CA KeyUsage omits keyEncipherment (RFC 9881).
 */
public final class X509CaCertificateGenerator {

    static final int BACKDATE_SECONDS = 3600;
    static final int SUBJECT_KEY_ID_LENGTH = 20;

    // Go crypto/x509.SignatureAlgorithm values accepted in SignatureAlgo
    static final int SHA256_WITH_RSA = 4;
    static final int SHA384_WITH_RSA = 5;
    static final int SHA512_WITH_RSA = 6;
    static final int ECDSA_WITH_SHA256 = 10;
    static final int ECDSA_WITH_SHA384 = 11;
    static final int ECDSA_WITH_SHA512 = 12;

    private static final Provider BC_PROVIDER = new BouncyCastleProvider();

    private X509CaCertificateGenerator() {
    }

    /**
     * @param config        CA config; defaults are applied as in Go {@code LoadDefaults}
     * @param privateKey    CA private key (e.g. a CloudHSM key handle)
     * @param keyProvider   JCA provider that owns the private key; null for the default providers
     * @param publicKey     CA public key matching the private key
     * @param uri           URI for the SAN, or null/empty to omit
     * @param now           issue time
     * @param log           receives warnings, may be null
     * @return the PEM encoded CA certificate
     */
    public static String generate(X509CaConfig config, PrivateKey privateKey, Provider keyProvider,
            PublicKey publicKey, String uri, Instant now,
            Consumer<String> log) {
        config.loadDefaults();
        final PublicKey caPublicKey = normalizePublicKey(publicKey);
        final SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(caPublicKey.getEncoded());
        final String algorithm = signatureAlgorithm(caPublicKey, config.getSignatureAlgo());
        final byte[] subjectKeyId = subjectKeyId(spki, config.getSubjectKeyId());
        if (subjectKeyId.length != SUBJECT_KEY_ID_LENGTH && log != null) {
            log.accept("SubjectKeyId \"" + config.getSubjectKeyId() + "\" is " + subjectKeyId.length
                    + " bytes, not the " + SUBJECT_KEY_ID_LENGTH
                    + " that RFC 5280 methods produce; some verifiers may not expect this");
        }

        final long start = now.getEpochSecond();
        final Date notBefore = Date.from(Instant.ofEpochSecond(start - BACKDATE_SECONDS));
        final Date notAfter = Date.from(Instant.ofEpochSecond(start + config.getValidityPeriod()));
        final X500Name subject = subject(config);

        try {
            X509v3CertificateBuilder builder = new X509v3CertificateBuilder(subject,
                    new BigInteger(128, new SecureRandom()), notBefore, notAfter, subject, spki)
                    .addExtension(Extension.keyUsage, true, keyUsage(caPublicKey))
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                    .addExtension(Extension.subjectKeyIdentifier, false,
                            new SubjectKeyIdentifier(subjectKeyId));
            GeneralNames sans = subjectAlternativeName(uri);
            if (sans != null) {
                builder.addExtension(Extension.subjectAlternativeName, false, sans);
            }
            X509CertificateHolder holder = builder.build(contentSigner(algorithm, privateKey, keyProvider));
            if (!holder.isSignatureValid(new JcaContentVerifierProviderBuilder()
                    .setProvider(BC_PROVIDER).build(caPublicKey))) {
                throw new CrypkiException("CA certificate signature does not verify with the public key");
            }
            X509Certificate cert = new JcaX509CertificateConverter().getCertificate(holder);
            return Crypto.convertToPEMFormat(cert);
        } catch (CrypkiException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new CrypkiException("Unable to generate x509 CA certificate: " + ex.getMessage(), ex);
        }
    }

    /**
     * Returns null when the certificate is valid at {@code now}, otherwise the reason it is not.
     */
    public static String invalidReason(X509Certificate cert, Instant now) {
        Date date = Date.from(now);
        if (date.after(cert.getNotAfter()) || date.before(cert.getNotBefore())) {
            return "invalid x509 CA certificate: valid between " + cert.getNotBefore().toInstant()
                    + " and " + cert.getNotAfter().toInstant();
        }
        return null;
    }

    /**
     * Re-creates the key from its SubjectPublicKeyInfo with BouncyCastle so
     * the algorithm name carries the ML-DSA parameter set (HSM providers may
     * only report the generic ML-DSA) and the key is usable for verification.
     */
    static PublicKey normalizePublicKey(PublicKey publicKey) {
        PublicKey normalized = null;
        try {
            normalized = BouncyCastleProvider.getPublicKey(
                    SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
        } catch (Exception ex) {
            throw new CrypkiException("Unable to parse CA public key: " + ex.getMessage(), ex);
        }
        if (normalized == null) {
            throw new CrypkiException("Unsupported CA public key algorithm: " + publicKey.getAlgorithm());
        }
        return normalized;
    }

    static String signatureAlgorithm(PublicKey publicKey, int signatureAlgo) {
        final String keyAlgorithm = publicKey.getAlgorithm();
        if (Crypto.isMlDsa(keyAlgorithm)) {
            if (signatureAlgo != 0) {
                throw new CrypkiException("SignatureAlgo " + signatureAlgo
                        + " does not apply to " + keyAlgorithm + " keys, remove it from the config");
            }
            return keyAlgorithm.toUpperCase(Locale.ROOT);
        }
        final boolean rsa = "RSA".equalsIgnoreCase(keyAlgorithm);
        final boolean ec = "EC".equalsIgnoreCase(keyAlgorithm) || "ECDSA".equalsIgnoreCase(keyAlgorithm);
        if (!rsa && !ec) {
            throw new CrypkiException("Unsupported CA key algorithm: " + keyAlgorithm);
        }
        switch (signatureAlgo) {
            case 0:
                return rsa ? "SHA256withRSA" : "SHA256withECDSA";
            case SHA256_WITH_RSA:
            case SHA384_WITH_RSA:
            case SHA512_WITH_RSA:
                if (!rsa) {
                    break;
                }
                return "SHA" + digestBits(signatureAlgo - SHA256_WITH_RSA) + "withRSA";
            case ECDSA_WITH_SHA256:
            case ECDSA_WITH_SHA384:
            case ECDSA_WITH_SHA512:
                if (!ec) {
                    break;
                }
                return "SHA" + digestBits(signatureAlgo - ECDSA_WITH_SHA256) + "withECDSA";
            default:
                throw new CrypkiException("Unsupported SignatureAlgo " + signatureAlgo);
        }
        throw new CrypkiException("SignatureAlgo " + signatureAlgo + " does not match the "
                + keyAlgorithm + " CA key");
    }

    private static int digestBits(int index) {
        return new int[]{256, 384, 512}[index];
    }

    /**
     * Same KeyUsage as Go GenCACert. ML-DSA keys cannot encipher keys, so
     * RFC 9881 forbids keyEncipherment for them.
     */
    static X509KeyUsage keyUsage(PublicKey publicKey) {
        int usage = X509KeyUsage.keyCertSign | X509KeyUsage.digitalSignature | X509KeyUsage.cRLSign;
        if (!Crypto.isMlDsa(publicKey.getAlgorithm())) {
            usage |= X509KeyUsage.keyEncipherment;
        }
        return new X509KeyUsage(usage);
    }

    /**
     * Port of Go crypki {@code ParseSubjectKeyId} and {@code hashedKeyID}:
     * {@code hash:sha1} (default), {@code hash:sha256}, {@code hex:<digits>}
     * or {@code text:<string>}.
     */
    static byte[] subjectKeyId(SubjectPublicKeyInfo spki, String spec) {
        if (spec == null || spec.trim().isEmpty()) {
            spec = X509CaConfig.DEFAULT_SUBJECT_KEY_ID;
        }
        final int index = spec.indexOf(':');
        if (index < 0) {
            throw new CrypkiException("SubjectKeyId \"" + spec
                    + "\" is missing a scheme, want \"hash:\", \"hex:\" or \"text:\"");
        }
        final String scheme = spec.substring(0, index);
        final String value = spec.substring(index + 1);
        switch (scheme.trim().toLowerCase(Locale.ROOT)) {
            case "hash":
                return hashedKeyId(spki, value.trim().toLowerCase(Locale.ROOT), spec);
            case "hex":
                return hexKeyId(value, spec);
            case "text":
                if (value.isEmpty()) {
                    throw new CrypkiException("SubjectKeyId \"" + spec + "\" has an empty literal");
                }
                return value.getBytes(StandardCharsets.UTF_8);
            default:
                throw new CrypkiException("SubjectKeyId \"" + spec + "\" has an unknown scheme \""
                        + scheme + "\", want \"hash\", \"hex\" or \"text\"");
        }
    }

    static byte[] hashedKeyId(SubjectPublicKeyInfo spki, String hash, String spec) {
        final Digest digest;
        if ("sha1".equals(hash)) {
            digest = new SHA1Digest();
        } else if ("sha256".equals(hash)) {
            digest = new SHA256Digest();
        } else {
            throw new CrypkiException("SubjectKeyId \"" + spec + "\" names an unknown hash \""
                    + hash + "\", want \"sha1\" or \"sha256\"");
        }
        final byte[] data = spki.getPublicKeyData().getBytes();
        final byte[] sum = new byte[digest.getDigestSize()];
        digest.update(data, 0, data.length);
        digest.doFinal(sum, 0);
        return Arrays.copyOf(sum, SUBJECT_KEY_ID_LENGTH);
    }

    static byte[] hexKeyId(String value, String spec) {
        final String digits = value.replaceAll("[:\\-\\s]", "");
        if (digits.isEmpty()) {
            throw new CrypkiException("SubjectKeyId \"" + spec + "\" has an empty literal");
        }
        if (digits.length() % 2 != 0 || !digits.matches("[0-9a-fA-F]+")) {
            throw new CrypkiException("SubjectKeyId \"" + spec + "\" is not valid hex");
        }
        byte[] id = new byte[digits.length() / 2];
        for (int i = 0; i < id.length; i++) {
            id[i] = (byte) Integer.parseInt(digits.substring(2 * i, 2 * i + 2), 16);
        }
        return id;
    }

    /**
     * Subject in Go {@code pkix.Name} order: C, ST, L, O, OU, CN. Values use
     * PrintableString when Go would, otherwise UTF8String.
     */
    static X500Name subject(X509CaConfig config) {
        List<RDN> rdns = new ArrayList<>();
        addRdn(rdns, BCStyle.C, config.getCountry());
        addRdn(rdns, BCStyle.ST, config.getState());
        addRdn(rdns, BCStyle.L, config.getLocality());
        addRdn(rdns, BCStyle.O, config.getOrganization());
        addRdn(rdns, BCStyle.OU, config.getOrganizationalUnit());
        addRdn(rdns, BCStyle.CN, config.getCommonName());
        return new X500Name(rdns.toArray(new RDN[0]));
    }

    private static void addRdn(List<RDN> rdns, ASN1ObjectIdentifier oid, String value) {
        if (value == null || value.isEmpty()) {
            return;
        }
        ASN1Encodable encoded = isPrintable(value) ? new DERPrintableString(value) : new DERUTF8String(value);
        rdns.add(new RDN(oid, encoded));
    }

    /**
     * Go encoding/asn1 PrintableString character set, which also allows '*' and '&'.
     */
    static boolean isPrintable(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            boolean ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
                    || " '()+,-./:=?*&".indexOf(ch) >= 0;
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /**
     * SAN with the optional URI. Unlike Go GenCACert the host name and IP
     * addresses are never included. Null when there is no URI.
     */
    static GeneralNames subjectAlternativeName(String uri) {
        if (uri == null || uri.isEmpty()) {
            return null;
        }
        try {
            return new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier,
                    new URI(uri).toString()));
        } catch (Exception ex) {
            throw new CrypkiException("Invalid SAN URI " + uri + ": " + ex.getMessage(), ex);
        }
    }

    /**
     * Signs with the key's own provider. HSM providers may register ML-DSA
     * under the generic name only, so that is tried after the parameter set.
     */
    static ContentSigner contentSigner(String algorithm, PrivateKey privateKey, Provider provider) {
        final AlgorithmIdentifier algorithmId = new DefaultSignatureAlgorithmIdentifierFinder().find(algorithm);
        List<String> names = new ArrayList<>();
        names.add(algorithm);
        if (Crypto.isMlDsa(algorithm)) {
            names.add(Crypto.ML_DSA);
        }
        Exception failure = null;
        for (String name : names) {
            try {
                Signature signature = provider == null
                        ? Signature.getInstance(name) : Signature.getInstance(name, provider);
                signature.initSign(privateKey);
                return new JcaSignatureContentSigner(algorithmId, signature);
            } catch (Exception ex) {
                failure = ex;
            }
        }
        throw new CrypkiException("Unable to create " + algorithm + " signer"
                + (provider == null ? "" : " with provider " + provider.getName()), failure);
    }

    static final class JcaSignatureContentSigner implements ContentSigner {

        private final AlgorithmIdentifier algorithmId;
        private final Signature signature;
        private final OutputStream stream;

        JcaSignatureContentSigner(AlgorithmIdentifier algorithmId, Signature signature) {
            this.algorithmId = algorithmId;
            this.signature = signature;
            this.stream = OutputStreamFactory.createStream(signature);
        }

        @Override
        public AlgorithmIdentifier getAlgorithmIdentifier() {
            return algorithmId;
        }

        @Override
        public OutputStream getOutputStream() {
            return stream;
        }

        @Override
        public byte[] getSignature() {
            try {
                return signature.sign();
            } catch (Exception ex) {
                throw new CrypkiException("Unable to sign CA certificate: " + ex.getMessage(), ex);
            }
        }
    }
}
