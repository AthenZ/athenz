# Certificate Signer
--------------------

* [Cert Signer Interfaces](#cert-signer-interfaces)
    * [Provider Attributes](#provider-attributes)
* [Configuration](#configuration)
* [Provided Implementations](#provided-implementations)
    * [Self Cert Signer](#self-cert-signer)
    * [HTTP Cert Signer](#http-cert-signer)
    * [Java Crypki (opt-in)](#java-crypki-opt-in)


Athenz supports service authentication with X.509 certificates. 
The services receive X509 certificates from ZTS which requires a cert 
signer implementation to sign and issue X509 certificates for Athenz Services.
This feature, commonly referred as Copper Argos, is described in the 
following [section](copper_argos.md).

## Cert Signer Interfaces
-------------------------

For ZTS servers to issue X509 certificates, the following two
interfaces must be implemented:

* [CertSignerFactory](https://github.com/AthenZ/athenz/blob/master/libs/java/server_common/src/main/java/com/yahoo/athenz/common/server/cert/CertSignerFactory.java).

The job of the CertSignerFactory class is to implement a single
`create()` method which returns an instance of CertSigner class
implementation.

* [CertSigner](https://github.com/AthenZ/athenz/blob/master/libs/java/server_common/src/main/java/com/yahoo/athenz/common/server/cert/CertSigner.java). 

This class implements six methods listed below:
  
  * generateX509Certificate():
      This method generates a signed X509 Certificate
      based on the given request. It takes three parameters `csr (Certificate request)`,
      requested key usage `keyUsage` (null for both server and client,
      otherwise specified usage type: server or client) and `expiryTime` 
      which specifies requested certificate expiration time in minutes
      and returns a X509 Certificate in PEM format
  * generateX509Certificate(CertSignerParameters): This method receives the same
      values as the method above in a single `CertSignerParameters` object, along with
      any attributes the instance provider marked for the signer (see
      [Provider Attributes](#provider-attributes)). ZTS always calls this method.
      The default implementation ignores the attributes and calls the method above,
      so existing signers work without changes. Signers that want the
      attributes override this method.
  * getCACertificate(): This method is to retrieve the CA certificate in PEM format that will be
      returned along with the x509 certificate back to the client.
  * generateSSHCertificate(): This method is to generate a SSH Certificate based on the given request.
  * getSSHCertificate(): This method is to retrieve the SSH Signer certificate for the given type.
  * getMaxCertExpiryTimeMins(): This method is to retrieve the certificate max expiry time supported
      by the given signer.
  * close(): This method is for closing  the certSigner signer object and release all
      allocated resources

During server startup, ZTS servers will load the configured cert signer factory
class and invoke the create method. Then it will use the CertSigner object returned
to issue X509 certificates to requesting services.

### Provider Attributes
-----------------------

An instance provider can pass key/value attributes it has validated to the
cert signer, for example so the signer can encode workload identity context
in a custom certificate extension. During instance register and refresh, the
provider adds entries prefixed with `certSignerAttr:` to the attributes in the
`InstanceConfirmation` object it returns:

```
certSignerAttr:<name> = <value>
```

ZTS removes these entries from the attributes, strips the prefix, and passes
them to the signer in `CertSignerParameters.getAttributes()`. They are not
returned to the client in the `InstanceIdentity` response. Attributes without
the prefix are never forwarded to the signer. The attributes map is empty for
role, user and external member certificates.

Java providers can use the helper
`InstanceUtils.setCertSignerAttribute(confirmation, name, value)`, which adds
the prefix and ignores empty names and values. Remote (HTTP) providers include
the prefixed keys in the `attributes` field of their JSON response.

Guidelines for providers:

* Only emit values derived from verified evidence (e.g. a signed instance
  document or a token whose signature was verified), and only after all
  validation has passed. Never copy client-supplied data.
* Emit the attributes from both `confirmInstance` and `refreshInstance`.
  Otherwise refreshed certificates won't include them.
* Values are strings. Encode multi-valued data yourself (e.g. comma-separated)
  and decode it in the signer.
* Keep the set small, since the signer may include every attribute in every
  certificate issued for that provider.

The AWS providers (`InstanceAWSProvider`, `InstanceAWSECSProvider` and
`InstanceAWSLambdaProvider`) set the following attributes (names are available as
constants in `InstanceProvider`):

| Attribute           | Value                                                    | Source                                                                                                                                      |
|---------------------|----------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------|
| `awsRuntimeAccount` | AWS account id where the workload is running             | Signed instance identity document, account matched by the STS `GetCallerIdentity` ARN, or the `aws_account` claim of the web identity token |
| `awsRuntimeRegion`  | AWS region where the workload is running                 | Signed instance identity document or the `source_region` claim of the web identity token                                                    |

An attribute is omitted when the attestation data doesn't provide a verified
value. For example, the region isn't available when a Lambda function or an ECS
task authenticates with STS credentials only.

`InstanceK8SProvider`, `InstanceCodeSigningProvider` and `SecureBootProvider`
don't set any attributes themselves, but they forward the attributes set by
their pluggable validators. A `KubernetesDistributionValidator` (K8S provider)
or `AttrValidator` (code signing and secure boot providers) implementation can
call
`InstanceUtils.setCertSignerAttribute` on the confirmation object it is given.
The provider keeps these attributes when it builds the attributes it returns,
and returns them only after all of its validation checks have passed. The same
guidelines apply: only set values the validator has verified.

## Configuration
----------------

ZTS Servers expect the configured cert signer factory class name in its
`athenz.zts.cert_signer_factory_class` system property.

For example,

```
-Dathenz.zts.cert_signer_factory_class=com.yahoo.athenz.zts.cert.impl.HttpCertSignerFactory
```

If you're installing and running Athenz services using the binary
packages provided, you can configure the cert signer factory class
in the conf/zts_server/zts.properties file for ZTS server:

```
athenz.zts.cert_signer_factory_class=com.yahoo.athenz.zts.cert.impl.HttpCertSignerFactory
```

## Provided Implementations
---------------------------

Here is the list of Athenz provided certificate signer implementations with a
brief description of each one.

### Self Cert Signer
--------------------

Class: com.yahoo.athenz.zts.cert.impl.SelfCertSignerFactory

This factory class creates and returns an object of SelfCertSigner class
[com.yahoo.athenz.zts.cert.impl.SelfCertSignerFactory](https://github.com/AthenZ/athenz/blob/master/servers/zts/src/main/java/com/yahoo/athenz/zts/cert/impl/SelfCertSigner.java) 
The private key file name, private key password and the DN for self signer can be configured by
using the following system properties:

* Key File: athenz.zts.self_signer_private_key_fname
* Key password: athenz.zts.self_signer_private_key_password
* DN: athenz.zts.self_signer_cert_dn

The key file must be a PEM encoded either RSA or EC private key.

### Http Cert Signer
--------------------

Class: com.yahoo.athenz.zts.cert.impl.HttpCertSignerFactory

This factory class creates and returns a object of HttpCertSigner class
[com.yahoo.athenz.zts.cert.impl.SelfCertSignerFactory](https://github.com/AthenZ/athenz/blob/master/servers/zts/src/main/java/com/yahoo/athenz/zts/cert/impl/HttpCertSigner.java)
This signer assumes you have a certificate singing daemon that
implements POST/GET REST /x509 and /ssh endpoints to sign and
return x.509 certificates.

The base uri of signer service and other settings can be configured by
using the following system properties:

* Base Uri of Cert Signer Service: athenz.zts.certsign_base_uri
* Connect Timeout: athenz.zts.certsign_connect_timeout
  This setting specifies in seconds the connect timeout. We are setting it to 10.
* Request Timeout: athenz.zts.certsign_request_timeout
  This setting specifies in seconds the request timeout. We are setting it to 5.
* Retry count: athenz.zts.certsign_retry_count
  This setting specifies the number of times the request
  should be retried if it's not completed with the requested
  timeout value. We are setting it to 3.

### Java Crypki (opt-in)
------------------------

Class: com.yahoo.athenz.zts.cert.impl.crypki.JavaCrypkiCertSignerFactory

In-process KMS/HSM signing. Selecting this factory enables the feature.
Existing `HttpCertSigner` deployments are not changed.

```
athenz.zts.cert_signer_factory_class=com.yahoo.athenz.zts.cert.impl.crypki.JavaCrypkiCertSignerFactory
athenz.zts.java_crypki_factory_class=io.athenz.server.aws.common.cert.impl.AwsKmsCrypkiSignerFactory
```

Backend factory classes:

* `io.athenz.server.aws.common.cert.impl.AwsKmsCrypkiSignerFactory`
* `io.athenz.server.aws.common.cert.impl.AwsCloudHsmCrypkiSignerFactory`
* `io.athenz.server.gcp.common.cert.impl.GcpKmsCrypkiSignerFactory`

KMS settings:

* `athenz.crypki.kms.ca_cert_map_path` — required JSON map: `"<signer key id>": { "keyId": "<AWS ARN/UUID/alias or full GCP CryptoKeyVersion resource name>", "caCertPath": "<CA PEM>" }`. Each signer key id used by ZTS needs an entry, and ids without one are rejected. For AWS, use a key ARN or UUID for `keyId`. If you use an alias, repointing it requires updating the CA PEM and restarting ZTS.
* `athenz.crypki.kms.key_id` — required default signer key id (used for empty or `x509-key` requests). It must be a key in the map, otherwise startup fails. If the map has its own `x509-key` entry, `x509-key` requests use that entry's key and CA instead, and `key_id` then applies only to empty ids
* `athenz.crypki.kms.ca_cert_path` and `athenz.crypki.kms.signing_algorithm` are no longer used
* The signing algorithm is derived from the KMS key itself (RSA keys use `SHA256withRSA`; EC keys use the hash matching the curve), so it is not configurable. This requires `kms:GetPublicKey` (AWS) or `cloudkms.cryptoKeyVersions.viewPublicKey` (GCP) in addition to the signing permission

Migrating existing KMS deployments is a breaking configuration change:

1. Put the old values in a one-entry map and point `key_id` at its id, for example `athenz.crypki.kms.key_id=default-ca` with `{ "default-ca": { "keyId": "<old key_id>", "caCertPath": "<old ca_cert_path>" } }`, and set `athenz.crypki.kms.ca_cert_map_path` to that file.
2. Find every signer key id in use: the `x509CertSignerKeyId` on ZMS domain and service metadata, any ids listed in `athenz.zts.svc_cert_signer_key_id_list`, and ids sent by clients on instance requests. Add a map entry (with `keyId` and `caCertPath`) for each one. Ids left out are rejected and those workloads stop getting certificates.
3. Grant the signer the extra permission described above before upgrading.

CloudHSM settings:

* `athenz.crypki.hsm.module_path` — PKCS#11 module (default `/opt/cloudhsm/lib/libcloudhsm_pkcs11.so`)
* `athenz.crypki.hsm.slot`
* `athenz.crypki.hsm.key_label` — default HSM label (`athenz-crypki-ca`)
* `athenz.crypki.hsm.pin_path` — CloudHSM PIN file (`username:password`)
* `athenz.crypki.hsm.ca_cert_path` — default CA PEM
* `athenz.crypki.hsm.ca_cert_map_path` — optional JSON map for per-tenant CAs

Instance-register/refresh `x509CertSignerKeyId` is a SimpleName
(`tenant-a-ca`). Domain/service metadata stores the same field as String.
Put that name in the map as `{ "keyId": "<key ARN or UUID>", "caCertPath": "..." }`
(an AWS alias also works, with the caveat above).
For CloudHSM the Athenz id is the PKCS#11 label unless `keyId` is set.
GCP KMS map entries must use the object form and set `keyId` to a full
CryptoKeyVersion resource
(`projects/.../cryptoKeys/{key}/cryptoKeyVersions/{version}`); a
path-only entry or a CryptoKey name is rejected by the GCP APIs.
Each tenant needs its own KMS key or HSM label. Pin that id on the
tenant domain or service (`x509CertSignerKeyId`). ZTS prefers service
metadata, then domain metadata, and only then the request field.
`athenz.zts.svc_cert_signer_key_id_list` is a global allowlist of
request ids, not a per-tenant bind. If a domain or service has no
signer set, a caller can pick another listed tenant id and mint under
that CA. Do not treat the allowlist as isolation.

If `athenz.zts.x509_ca_cert_fname` is set, ZTS returns that global CA
bundle and does not ask the signer for the tenant CA. Leave it unset for
per-tenant issuance, or list each tenant id in
`athenz.zts.x509_ca_cert_keyid_fname` (`key-id:bundle-path,...`).
ZTS also caches each signer CA from `getCACertificate` until restart, so
replace a tenant CA PEM and restart ZTS together.
