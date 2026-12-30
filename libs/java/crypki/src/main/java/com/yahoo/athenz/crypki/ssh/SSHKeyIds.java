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

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.yahoo.athenz.zts.SSHCertRequest;
import com.yahoo.athenz.zts.SSHCertRequestMeta;
import org.bouncycastle.util.encoders.Hex;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Key id field of the certificates, which sshd logs on every login.
 */
final class SSHKeyIds {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final DateTimeFormatter CR_TIME = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss");
    private static final int TRANS_ID_LENGTH = 5;
    private static final int KEY_ID_VERSION = 1;
    private static final int TOUCH_POLICY_NEVER = 1;

    private final SecureRandom random = new SecureRandom();

    // the server can't tell where the private key is, so only the operator can
    // state that all user keys are hardware backed

    private final boolean userHwKey = Boolean.parseBoolean(System.getProperty(SSHConsts.PROP_USER_KEY_ID_HW_KEY));

    /**
     * Version 1 of the YSSHCA key id. The PAM modules on the target hosts
     * parse this document and require every one of these fields.
     */
    String user(SSHCertRequest request) {
        final SSHCertRequestMeta meta = request.getCertRequestMeta();
        final String origin = emptyIfNull(meta.getOrigin());
        final byte[] transId = new byte[TRANS_ID_LENGTH];
        random.nextBytes(transId);

        ObjectNode node = MAPPER.createObjectNode();
        request.getCertRequestData().getPrincipals().forEach(node.putArray("prins")::add);
        node.put("transID", Hex.toHexString(transId))
                .put("reqUser", emptyIfNull(meta.getRequestor()))
                .put("reqIP", SSHSourceAddress.isIpAddress(origin) ? origin : "")
                .put("reqHost", origin)
                .put("isFirefighter", false)
                .put("isHWKey", userHwKey)
                .put("isHeadless", false)
                .put("isNonce", false)
                .put("usage", 0)
                .put("touchPolicy", TOUCH_POLICY_NEVER)
                .put("ver", KEY_ID_VERSION);
        return node.toString();
    }

    String host(SSHCertRequest request, String suffix) {
        final SSHCertRequestMeta meta = request.getCertRequestMeta();
        final List<String> keyIdPrincipals = meta.getKeyIdPrincipals();
        final List<String> principals = keyIdPrincipals == null || keyIdPrincipals.isEmpty()
                ? request.getCertRequestData().getPrincipals() : keyIdPrincipals;
        final String transId = meta.getTransId() == null
                ? String.valueOf(System.currentTimeMillis()) : meta.getTransId();
        final String keyId = "prins=" + String.join(",", principals)
                + ", crTime=" + CR_TIME.format(LocalDateTime.now(ZoneOffset.UTC))
                + ", host=" + meta.getOrigin()
                + ", reqU=" + meta.getRequestor()
                + ", reqIP=" + meta.getOrigin()
                + ", transID=" + transId
                + ", isHWKey=false, touchPolicy=0, isFirefighter=false, isHeadless=true"
                + suffix;
        // request values must not be able to add lines to the sshd log
        return keyId.replaceAll("\\p{Cntrl}", "");
    }

    private static String emptyIfNull(String value) {
        return value == null ? "" : value;
    }
}
