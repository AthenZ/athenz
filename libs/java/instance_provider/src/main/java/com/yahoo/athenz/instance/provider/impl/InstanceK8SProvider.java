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

import com.yahoo.athenz.auth.Authorizer;
import com.yahoo.athenz.auth.KeyStore;
import com.yahoo.athenz.instance.provider.*;
import com.yahoo.rdl.JSON;
import org.eclipse.jetty.util.StringUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLContext;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public class InstanceK8SProvider implements InstanceProvider {

    private static final Logger LOGGER = LoggerFactory.getLogger(InstanceK8SProvider.class);
    static final String ZTS_PROP_K8S_CERT_VALIDITY = "athenz.zts.k8s_cert_validity";
    static final String ZTS_PROP_K8S_PROVIDER_DISTRIBUTION_VALIDATOR_FACTORY_CLASS = "athenz.zts.k8s_provider_distribution_validator_factory_class";
    long certValidityTime;
    KubernetesDistributionValidatorFactory kubernetesDistributionValidatorFactory;
    Map<String, KubernetesDistributionValidator> kubernetesDistributionValidatorMap;
    Authorizer authorizer = null;

    @Override
    public Scheme getProviderScheme() {
        return Scheme.CLASS;
    }

    @Override
    public void setAuthorizer(Authorizer authorizer) {
        this.authorizer = authorizer;
    }

    public ProviderResourceException error(String message) {
        return error(ProviderResourceException.FORBIDDEN, message);
    }

    public ProviderResourceException error(int errorCode, String message) {
        LOGGER.error(message);
        return new ProviderResourceException(errorCode, message);
    }

    @Override
    public void initialize(String provider, String endpoint, SSLContext sslContext, KeyStore keyStore) {
        int certValidityDays = Integer.parseInt(System.getProperty(ZTS_PROP_K8S_CERT_VALIDITY, "7"));
        certValidityTime = TimeUnit.MINUTES.convert(certValidityDays, TimeUnit.DAYS);
        kubernetesDistributionValidatorFactory = newKubernetesDistributionValidatorFactory();
        if (kubernetesDistributionValidatorFactory != null) {
            kubernetesDistributionValidatorFactory.initialize();
            kubernetesDistributionValidatorMap = kubernetesDistributionValidatorFactory.getSupportedDistributions();
            kubernetesDistributionValidatorMap.forEach((key, value) -> value.initialize(sslContext, authorizer));
        }
    }

     KubernetesDistributionValidatorFactory newKubernetesDistributionValidatorFactory() {
        final String factoryClass = System.getProperty(ZTS_PROP_K8S_PROVIDER_DISTRIBUTION_VALIDATOR_FACTORY_CLASS);
        if (factoryClass == null) {
            return null;
        }
         KubernetesDistributionValidatorFactory tempKubernetesDistributionValidatorFactory;
        try {
            tempKubernetesDistributionValidatorFactory = (KubernetesDistributionValidatorFactory) Class.forName(factoryClass).getConstructor().newInstance();
        } catch (Exception e) {
            LOGGER.error("Invalid KubernetesDistributionValidatorFactory class: {}", factoryClass, e);
            throw new IllegalArgumentException("Invalid KubernetesDistributionValidatorFactory class");
        }
        return tempKubernetesDistributionValidatorFactory;
    }

    @Override
    public InstanceConfirmation confirmInstance(InstanceConfirmation confirmation) throws ProviderResourceException {
        IdTokenAttestationData attestationData = JSON.fromString(confirmation.getAttestationData(),
                IdTokenAttestationData.class);

        final Map<String, String> instanceAttributes = confirmation.getAttributes();

        KubernetesDistributionValidator kubernetesDistributionValidator =
                kubernetesDistributionValidatorMap.get(instanceAttributes.get(ZTS_INSTANCE_CLOUD));

        if (kubernetesDistributionValidator == null) {
            throw error("Provided cloud is not supported");
        }

        StringBuilder errMsg = new StringBuilder(256);

        // first lets get the issuer from the id_token and verify it
        // no signature verification since we don't have the issuer public keys yet.
        String issuer = kubernetesDistributionValidator.validateIssuer(confirmation, attestationData, errMsg);
        if (StringUtil.isEmpty(issuer)) {
            throw error("Issuer is invalid or issuer validation failed. Additional details=" + errMsg);
        }

        // now that we have verified the issuer, lets validate the id_token signature in attestationData
        if (!kubernetesDistributionValidator.validateAttestationData(confirmation, attestationData, issuer, errMsg)) {
            throw error("id_token in the attestation data is invalid. Additional details=" + errMsg);
        }

        LOGGER.debug("confirmInstance: domain={} service={} issuer={} attestationSubject={}",
                confirmation.getDomain(), confirmation.getService(), issuer,
                instanceAttributes.get(InstanceProvider.ZTS_INSTANCE_ATTESTATION_DATA_SUBJECT));

        // if the request includes a spiffe uri then its namespace component becomes part
        // of the issued identity, so we must verify it against the namespace of the service
        // account that our validated id_token was issued for. the namespace in the uri is
        // otherwise only matched against the namespace value given in the request, which
        // is not attested

        if (!validateSpiffeUriNamespace(instanceAttributes)) {
            throw error("namespace mismatch between attestation id_token and spiffe uri");
        }

        // skip DNS validation for SPIFFE SVIDs with no DNS SANs
        final String sanDns = instanceAttributes.get(InstanceProvider.ZTS_INSTANCE_SAN_DNS);
        final String sanUri = instanceAttributes.get(InstanceProvider.ZTS_INSTANCE_SAN_URI);
        boolean spiffeSvidWithNoDns = StringUtil.isEmpty(sanDns) &&
                sanUri != null && sanUri.startsWith("spiffe://");

        if (!spiffeSvidWithNoDns && !kubernetesDistributionValidator.validateSanDNSEntries(confirmation, errMsg)) {
            throw error("Unable to validate certificate request hostnames. Additional details=" + errMsg);
        }

        // all checks passed so carry over any cert signer attributes set by the
        // distribution validator before replacing the request attributes

        final Map<String, String> certSignerAttrs = InstanceUtils.extractCertSignerAttributes(confirmation.getAttributes());

        Map<String, String> attributes = new HashMap<>();
        attributes.put(InstanceProvider.ZTS_CERT_EXPIRY_TIME, Long.toString(certValidityTime));
        attributes.put(ZTS_CERT_REFRESH, "false");
        confirmation.setAttributes(attributes);
        certSignerAttrs.forEach((name, value) -> InstanceUtils.setCertSignerAttribute(confirmation, name, value));

        return confirmation;
    }

    /**
     * Verify that the namespace in the request's spiffe uri matches the namespace from the
     * subject of the validated id_token. Requests without a spiffe uri carry no namespace
     * in their identity, so there is nothing to verify in that case.
     * @param instanceAttributes attributes from the confirmation request
     * @return true if the namespaces match or the request has no spiffe uri, false otherwise
     */
    boolean validateSpiffeUriNamespace(final Map<String, String> instanceAttributes) {

        final String spiffeNamespace = InstanceUtils.getNamespaceFromSpiffeUri(
                instanceAttributes.get(InstanceProvider.ZTS_INSTANCE_SAN_URI));
        if (spiffeNamespace == null) {
            return true;
        }

        final String tokenNamespace = InstanceUtils.getNamespaceFromIdTokenSubject(
                instanceAttributes.get(InstanceProvider.ZTS_INSTANCE_ATTESTATION_DATA_SUBJECT));

        if (!spiffeNamespace.equals(tokenNamespace)) {
            LOGGER.error("validateSpiffeUriNamespace: namespace mismatch: spiffe-uri={} id_token={}",
                    spiffeNamespace, tokenNamespace);
            return false;
        }
        return true;
    }

    @Override
    public InstanceConfirmation refreshInstance(InstanceConfirmation confirmation) throws ProviderResourceException {
        // we do not allow refresh of K8S certificates
        throw error("Generic K8S X.509 Certificates cannot be refreshed");
    }
}
