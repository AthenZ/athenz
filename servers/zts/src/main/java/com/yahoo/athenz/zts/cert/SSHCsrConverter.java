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
package com.yahoo.athenz.zts.cert;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.yahoo.athenz.zts.SSHCertRequest;
import com.yahoo.athenz.zts.SSHCertRequestData;
import com.yahoo.athenz.zts.SSHCertRequestMeta;
import com.yahoo.athenz.zts.ZTSConsts;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Objects;

/**
 * Converts the legacy free-form ssh csr into certificate request data and meta
 * fields. Only used with ssh signers that do not support the csr themselves.
 */
final class SSHCsrConverter {

    private static final Logger LOGGER = LoggerFactory.getLogger(SSHCsrConverter.class);

    private static final ObjectMapper JSON_MAPPER = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    static final class Csr {
        @JsonProperty("principals") List<String> principals;
        @JsonProperty("xprincipals") List<String> xPrincipals;
        @JsonProperty("ips") List<String> ips;
        @JsonProperty("pubkey") String pubkey;
        @JsonProperty("reqip") String reqip;
        @JsonProperty("requser") String requser;
        @JsonProperty("certtype") String certtype;
        @JsonProperty("transid") String transid;
        @JsonProperty("command") String command;
    }

    private SSHCsrConverter() {
    }

    /**
     * @param sshCsr legacy csr
     * @param certType required certificate type
     * @return converted request or null if the csr is invalid or for another type
     */
    static SSHCertRequest convert(final String sshCsr, final String certType) {

        Csr csr;
        try {
            csr = JSON_MAPPER.readValue(sshCsr, Csr.class);
        } catch (Exception ex) {
            // the csr is set by the client and the parser message can include parts of it
            LOGGER.error("Unable to parse SSH CSR: {}", ex.getClass().getSimpleName());
            return null;
        }
        if (csr == null || !certType.equals(csr.certtype)) {
            LOGGER.error("SSH CSR is not for certificate type {}", certType);
            return null;
        }

        if (hasNull(csr.principals) || hasNull(csr.xPrincipals)) {
            LOGGER.error("SSH CSR has a null principal");
            return null;
        }

        SSHCertRequestData data = new SSHCertRequestData().setPublicKey(csr.pubkey);
        SSHCertRequestMeta meta = new SSHCertRequestMeta().setCertType(certType)
                .setRequestor(csr.requser).setOrigin(csr.reqip).setTransId(csr.transid);

        if (ZTSConsts.ZTS_SSH_HOST.equals(certType)) {

            // xprincipals are the certificate principals while principals are
            // only for the key id. agents that send no xprincipals would end up
            // with a certificate that is valid for any host, so in that case we
            // use the principals. ips and command do not apply to host certs.

            data.setPrincipals(csr.xPrincipals == null || csr.xPrincipals.isEmpty() ? csr.principals : csr.xPrincipals);
            meta.setKeyIdPrincipals(csr.principals);
        } else {
            data.setPrincipals(csr.principals).setSources(csr.ips).setCommand(csr.command);
        }
        return new SSHCertRequest().setCertRequestData(data).setCertRequestMeta(meta);
    }

    private static boolean hasNull(List<String> values) {
        return values != null && values.stream().anyMatch(Objects::isNull);
    }
}
