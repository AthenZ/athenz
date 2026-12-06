/*
 *
 *  Copyright The Athenz Authors
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */
package com.yahoo.athenz.container;

import org.bouncycastle.jsse.BCSSLEngine;
import org.bouncycastle.jsse.BCSSLParameters;
import org.eclipse.jetty.util.ssl.SslContextFactory;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import java.security.KeyStore;
import java.security.cert.CRL;
import java.util.Collection;

/**
 * This class is used to extend the default Jetty TrustManager with {@link AthenzTrustManagerProxy}
 * and to configure the TLS signature schemes when the BouncyCastle JSSE provider is used.
 */
public class AthenzSslContextFactory extends SslContextFactory.Server {

    private String[] signatureSchemes = null;

    /**
     * Set the TLS signature schemes to be used for both the signature_algorithms and
     * signature_algorithms_cert extensions. They are only applied to BouncyCastle JSSE
     * engines since the standard SSLParameters api does not support them in java 17.
     * @param signatureSchemes list of signature scheme names (e.g. mldsa65)
     */
    public void setSignatureSchemes(String[] signatureSchemes) {
        this.signatureSchemes = signatureSchemes;
    }

    public String[] getSignatureSchemes() {
        return signatureSchemes;
    }

    @Override
    public void customize(SSLEngine sslEngine) {
        super.customize(sslEngine);
        if (signatureSchemes != null && sslEngine instanceof BCSSLEngine) {
            BCSSLEngine bcSslEngine = (BCSSLEngine) sslEngine;
            BCSSLParameters parameters = bcSslEngine.getParameters();
            parameters.setSignatureSchemes(signatureSchemes);
            parameters.setSignatureSchemesCert(signatureSchemes);
            bcSslEngine.setParameters(parameters);
        }
    }

    public TrustManager[] getTrustManagers(KeyStore trustStore, Collection<? extends CRL> crls) throws Exception {
        TrustManager[] trustManagers = super.getTrustManagers(trustStore, crls);
        
        for (int i = 0; i < trustManagers.length; i++) {
            if (trustManagers[i] instanceof X509ExtendedTrustManager) {
                trustManagers[i] = new AthenzTrustManagerProxy((X509ExtendedTrustManager) trustManagers[i]);
            }
        }
        return trustManagers;
    }
        
}
