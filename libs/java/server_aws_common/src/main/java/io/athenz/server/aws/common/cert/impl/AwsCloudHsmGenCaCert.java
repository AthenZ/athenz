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

import com.yahoo.athenz.auth.util.Crypto;
import com.yahoo.athenz.crypki.CrypkiException;
import com.yahoo.athenz.crypki.x509.X509CaCertificateGenerator;
import com.yahoo.athenz.crypki.x509.X509CaConfig;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Arrays;

/**
 * CloudHSM JCE port of Go crypki {@code cmd/gen-cacert}. Generates a
 * self-signed X.509 CA certificate for an existing CloudHSM key pair
 * (RSA, EC or ML-DSA). The cloudhsm-jce jar must be on the classpath.
 * Unlike Go, the host name and IP addresses are never included in the
 * certificate SAN.
 *
 * <pre>
 * java -cp ... io.athenz.server.aws.common.cert.impl.AwsCloudHsmGenCaCert \
 *     -config ca.json [-out /tmp/509_ca.crt] [-uri URI]
 * </pre>
 *
 * As in Go, a valid certificate already at {@code -out} is printed rather
 * than replaced; otherwise a new one is written there and printed.
 */
public final class AwsCloudHsmGenCaCert {

    static final String DEFAULT_CA_OUT_PATH = "/tmp/509_ca.crt";

    static final int EXIT_OK = 0;
    static final int EXIT_FAILURE = 1;
    static final int EXIT_USAGE = 2;

    static final String USAGE = "Usage of AwsCloudHsmGenCaCert:\n"
            + "  -config string\n"
            + "        CA cert configuration file\n"
            + "  -out string\n"
            + "        the output path of the generated CA cert (default \"" + DEFAULT_CA_OUT_PATH + "\")\n"
            + "  -uri string\n"
            + "        URI value to include in CA cert SAN\n";

    private AwsCloudHsmGenCaCert() {
    }

    public static void main(String[] args) {
        // as in Go, only the PEM goes to stdout: library logging (slf4j console
        // appenders write to System.out) is sent to stderr with the diagnostics
        PrintStream stdout = System.out;
        System.setOut(System.err);
        System.exit(run(args, stdout, System.err));
    }

    static final class Options {
        String config = "";
        String out = DEFAULT_CA_OUT_PATH;
        String uri = "";
        boolean help;
    }

    static final class HsmKey {
        final PrivateKey privateKey;
        final PublicKey publicKey;
        final Provider provider;

        HsmKey(PrivateKey privateKey, PublicKey publicKey, Provider provider) {
            this.privateKey = privateKey;
            this.publicKey = publicKey;
            this.provider = provider;
        }
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        final Options options;
        try {
            options = parseArgs(args);
        } catch (IllegalArgumentException ex) {
            err.println(ex.getMessage());
            err.print(USAGE);
            return EXIT_USAGE;
        }
        if (options.help) {
            err.print(USAGE);
            return EXIT_OK;
        }
        try {
            out.println(generate(options, err));
            return EXIT_OK;
        } catch (Exception ex) {
            err.println(ex.getMessage());
            return EXIT_FAILURE;
        }
    }

    /**
     * Go {@code flag} syntax: {@code -name value}, {@code -name=value} or
     * {@code --name}.
     * Parsing stops at the first non-flag argument or at {@code --}.
     */
    static Options parseArgs(String[] args) {
        Options options = new Options();
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("--".equals(arg)) {
                break;
            }
            if (arg.length() < 2 || arg.charAt(0) != '-') {
                break;
            }
            String name = arg.substring(arg.startsWith("--") ? 2 : 1);
            String value = null;
            int eq = name.indexOf('=');
            if (eq >= 0) {
                value = name.substring(eq + 1);
                name = name.substring(0, eq);
            }
            switch (name) {
                case "h":
                case "help":
                    options.help = true;
                    return options;
                case "config":
                case "out":
                case "uri":
                    if (value == null) {
                        if (i + 1 >= args.length) {
                            throw new IllegalArgumentException("flag needs an argument: -" + name);
                        }
                        value = args[++i];
                    }
                    if ("config".equals(name)) {
                        options.config = value;
                    } else if ("out".equals(name)) {
                        options.out = value;
                    } else {
                        options.uri = value;
                    }
                    break;
                default:
                    throw new IllegalArgumentException("flag provided but not defined: -" + name);
            }
        }
        return options;
    }

    static String generate(Options options, PrintStream err) throws Exception {
        if (options.config.isEmpty()) {
            throw new CrypkiException("no CA cert configuration file specified");
        }
        final String caOutPath = options.out.isEmpty() ? DEFAULT_CA_OUT_PATH : options.out;
        final X509CaConfig config = X509CaConfig.load(Paths.get(options.config));

        final HsmKey hsmKey = loadHsmKey(config.getKeyLabel(), config.getUserPinPath());

        final Path outPath = Paths.get(caOutPath);
        final Instant now = Instant.now();
        X509Certificate existing = existingCertificate(outPath, now, err);
        if (existing != null) {
            if (!Arrays.equals(existing.getPublicKey().getEncoded(), hsmKey.publicKey.getEncoded())) {
                err.println("warning: existing CA cert " + caOutPath + " does not match the public key of "
                        + config.getKeyLabel() + "; remove it to generate a new one");
            }
            return Crypto.convertToPEMFormat(existing).trim();
        }

        final String pem = X509CaCertificateGenerator.generate(config, hsmKey.privateKey, hsmKey.provider,
                hsmKey.publicKey, options.uri, now, err::println);
        writeCertificate(outPath, pem, err);
        return pem.trim();
    }

    static X509Certificate existingCertificate(Path path, Instant now, PrintStream err) {
        final String pem;
        try {
            pem = Files.readString(path);
        } catch (Exception ex) {
            err.println("unable to read file " + path + ": " + ex.getMessage());
            return null;
        }
        X509Certificate cert;
        try {
            cert = Crypto.loadX509Certificate(pem);
        } catch (Exception ex) {
            cert = null;
        }
        if (cert == null) {
            err.println("unable to parse x509 certificate in " + path);
            return null;
        }
        String reason = X509CaCertificateGenerator.invalidReason(cert, now);
        if (reason != null) {
            err.println(reason);
            return null;
        }
        return cert;
    }

    static void writeCertificate(Path path, String pem, PrintStream err) {
        try {
            boolean created = !Files.exists(path, LinkOption.NOFOLLOW_LINKS);
            // the default output path is in /tmp so never follow a symbolic link
            // that might point at an unrelated file
            Files.writeString(path, pem, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
            if (created && path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"));
            }
            err.println("new x509 CA cert written to " + path);
        } catch (Exception ex) {
            err.println("new CA cert generated, but unable to write to file " + path + ": " + ex.getMessage());
            err.println("cert generated: " + pem);
        }
    }

    static HsmKey loadHsmKey(String label, String pinPath) throws Exception {
        if (label == null || label.isEmpty()) {
            throw new CrypkiException("KeyLabel is required in the CA cert configuration");
        }
        if (pinPath == null || pinPath.isEmpty()) {
            throw new CrypkiException("UserPinPath is required in the CA cert configuration");
        }
        if (!AwsCloudHsmClient.cloudHsmJcePresent()) {
            throw new CrypkiException("CloudHSM JCE provider is not on the classpath"
                    + " (add /opt/cloudhsm/java/cloudhsm-jce-*.jar)");
        }
        char[] pin = AwsCloudHsmClient.readPin(pinPath);
        try {
            Provider provider = AwsCloudHsmClient.cloudHsmJceProvider();
            AwsCloudHsmClient.loginCloudHsmJce(provider, pin);
            PrivateKey privateKey = AwsCloudHsmClient.loadCloudHsmJcePrivateKey(provider, label, pin);
            if (privateKey == null) {
                throw new CrypkiException("CloudHSM JCE private key not found for label " + label);
            }
            PublicKey publicKey = AwsCloudHsmClient.loadCloudHsmJcePublicKey(label, pin);
            return new HsmKey(privateKey, publicKey, provider);
        } finally {
            Arrays.fill(pin, '\0');
        }
    }
}
