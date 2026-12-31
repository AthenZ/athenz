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

import com.yahoo.athenz.crypki.CrypkiException;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * Builds and signs OpenSSH certificates as described in the OpenSSH
 * PROTOCOL.certkeys document.
 */
final class SSHCertificateMinter {

    static final String FORCE_COMMAND = "force-command";

    private static final int TYPE_USER = 1;
    private static final int TYPE_HOST = 2;
    private static final int NONCE_LENGTH = 32;

    // start time is moved back since the clock of the ssh peer may be behind
    private static final int BACKDATE_SECS = 3600;

    private static final SortedMap<String, String> USER_EXTENSIONS = new TreeMap<>(Map.of(
            "permit-X11-forwarding", "",
            "permit-agent-forwarding", "",
            "permit-port-forwarding", "",
            "permit-pty", "",
            "permit-user-rc", ""));

    // sshd allows forwarding and runs the user rc file even if the certificate
    // is limited to a command
    private static final SortedMap<String, String> USER_COMMAND_EXTENSIONS = new TreeMap<>(Map.of(
            "permit-pty", ""));

    private final SecureRandom random = new SecureRandom();

    String mintUser(SSHCaKey caKey, String publicKey, String keyId, List<String> principals,
            Map<String, String> criticalOptions, int validitySecs) {
        return mint(caKey, TYPE_USER, publicKey, keyId, principals, new TreeMap<>(criticalOptions),
                criticalOptions.containsKey(FORCE_COMMAND) ? USER_COMMAND_EXTENSIONS : USER_EXTENSIONS,
                validitySecs);
    }

    /**
     * OpenSSH defines no critical options or extensions for host certificates
     * and refuses a host certificate with any critical option.
     */
    String mintHost(SSHCaKey caKey, String publicKey, String keyId, List<String> principals, int validitySecs) {
        return mint(caKey, TYPE_HOST, publicKey, keyId, principals, new TreeMap<>(), new TreeMap<>(), validitySecs);
    }

    private String mint(SSHCaKey caKey, int type, String publicKey, String keyId, List<String> principals,
            SortedMap<String, String> criticalOptions, SortedMap<String, String> extensions, int validitySecs) {

        // a certificate without principals is valid for every user or host
        if (principals == null || principals.isEmpty()) {
            throw new CrypkiException(400, "No SSH principals specified");
        }

        final SSHPublicKey subjectKey = SSHPublicKey.parse(publicKey);
        final byte[] nonce = new byte[NONCE_LENGTH];
        random.nextBytes(nonce);
        final long now = Instant.now().getEpochSecond();

        SSHWriter principalList = new SSHWriter();
        principals.forEach(principalList::string);

        final byte[] tbs = new SSHWriter()
                .string(subjectKey.getCertType())
                .string(nonce)
                .raw(subjectKey.getParameters())
                .uint64(random.nextLong() & Long.MAX_VALUE)
                .uint32(type)
                .string(keyId)
                .string(principalList.toByteArray())
                .uint64(now - BACKDATE_SECS)
                .uint64(now + validitySecs)
                .string(options(criticalOptions))
                .string(options(extensions))
                .string("")
                .string(caKey.getBlob())
                .toByteArray();

        final byte[] certificate = new SSHWriter().raw(tbs).string(caKey.sign(tbs)).toByteArray();
        return subjectKey.getCertType() + " " + Base64.getEncoder().encodeToString(certificate) + "\n";
    }

    // options must be in lexical order. the value is itself wrapped in a
    // string, except for flags which have empty data
    private static byte[] options(SortedMap<String, String> options) {
        SSHWriter writer = new SSHWriter();
        options.forEach((name, value) -> writer.string(name)
                .string(value.isEmpty() ? new byte[0] : new SSHWriter().string(value).toByteArray()));
        return writer.toByteArray();
    }
}
