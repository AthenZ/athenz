# SIA for BuildKite

The SIA utility must be installed in the BuildKite runtime to allow the BuildKite
to authenticate with Athenz and obtain the service identity x.509 certificate.

```
/usr/local/bin/sia -zts <zts-server-url> -domain <athenz-domain> -service <athenz-service> -dns-domain <dns-domain> -key-file <key-file> -cert-file <cert-file>
```

The utility will generate a unique private key and obtain a service identity x.509 certificate
from Athenz and store the key and certificate in the specified files.

By default, the utility generates an RSA 2048-bit key. Use the `-key-type` option to generate
an EC (P-256) key or a post-quantum ML-DSA key instead: `rsa` (default), `ec`, `ml-dsa`
(same as `ml-dsa-65`), `ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`. RSA keys are stored in PKCS#1
format, EC keys in SEC 1 format and ML-DSA keys in PKCS#8 format.

Use the `-x509-cert-signer-key-id` option to ask ZTS to sign the certificate with a specific
signer key, for example an ML-DSA CA key. The key id must be listed in the ZTS server's
`athenz.zts.svc_cert_signer_key_id_list` setting.

```
/usr/local/bin/sia ... -key-type ml-dsa -x509-cert-signer-key-id host_x509_ml_dsa
```

As part of its output, the agent shows the action and resource values that the domain administrator
must use to configure the Athenz services to allow the BuildKite runner to authorize:

```
2024/02/15 17:05:43 Action:                    build-kite.build
2024/02/15 17:05:43 Resource for main service: athens.builder:organization:my-org:pipeline:my-pipeline:ref:refs/heads/main:*
2024/02/15 17:05:43 Resource for PR service:   athens.builder:organization:my-org:pipeline:my-pipeline:*
```