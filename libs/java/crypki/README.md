# athenz-crypki

Generic Athenz X.509 signing library. ZTS builds a sign request and calls
`CrypkiSigner`. Backends plug in without changing the ZTS cert-signer contract.

This is a **library**, not a standalone signing service. The historical
[Go Crypki](https://github.com/theparanoids/crypki) project is a separate
process that talks to an HSM over PKCS#11 and exposes REST/gRPC. This module
gives ZTS the same X.509 minting path either by calling that Go service over
HTTP, or by signing in-process with KMS / HSM.

See also the ZTS-facing page: [Certificate Signer](../../../docs/cert_signer.md).

## How the library works

ZTS already has a `CertSigner` SPI (`athenz.zts.cert_signer_factory_class`).
This module sits under that SPI:

1. `CrypkiRequestFactory` turns ZTS arguments (CSR PEM, provider, key usage,
   expiry minutes, priority, signer key id) into a generic `X509SignRequest`.
   Key-id resolution matches the historical HTTP client: explicit `signerKeyId`,
   else a per-provider map, else `x509-key`.
2. `CrypkiSigner.sign(X509SignRequest)` returns a PEM leaf certificate.
   `getCACertificate(keyId)` returns the CA PEM that ZTS ships back to the client.
3. `CrypkiCertSigner` is the `CertSigner` adapter used by the KMS/HSM factories.
4. Cloud SDKs stay out of this jar. `KmsClient` and `HsmClient` are interfaces
   here; AWS and GCP implement them in `athenz-server-aws-common` and
   `athenz-server-gcp-common`.

Per-tenant CAs use ZTS `x509CertSignerKeyId` (SimpleName on instance
requests, String on domain/service metadata; typically `tenant-a-ca`, not
`alias/...`).

**KMS (AWS and GCP):** every signer id that ZTS can use must have an entry in
`athenz.crypki.kms.ca_cert_map_path` with both `keyId` (an AWS ARN, UUID or
alias, or a full GCP CryptoKeyVersion resource name) and `caCertPath`. An id
with no entry is rejected with a 400 that ZTS returns to the caller; path-only entries and implicit
`alias/<id>` names are no longer accepted. Empty and `x509-key` requests use
`athenz.crypki.kms.key_id`, which must itself be a map key. On first use of
each key the signer checks that the CA PEM contains the KMS key's public key
and refuses to sign otherwise.

**CloudHSM:** the optional map and `athenz.crypki.hsm.ca_cert_path` default
still apply; the Athenz id is the PKCS#11 label unless `keyId` is set.

Each tenant must have its own KMS key or HSM label; sharing one signing key
across CA PEMs does not isolate tenants. Pin the Athenz signer id on the
tenant domain or service. `athenz.zts.svc_cert_signer_key_id_list` only gates
request ids when that metadata is empty; it does not bind a principal to a
tenant CA.

```
SIA / instance provider
  → ZTS (validates CSR, Copper Argos)
      → CertSigner
          → CrypkiRequestFactory
          → CrypkiSigner.sign()
               → HttpCrypkiSigner     (remote Go Crypki)
               → KmsCrypkiSigner      (AWS KMS / GCP KMS)
               → HsmCrypkiSigner      (CloudHSM / PKCS#11)
```

## Deployments

Existing ZTS `HttpCertSigner` / `HttpCertSignerFactory` code is unchanged.
In-process Java Crypki is opt-in by selecting its factory:

```
athenz.zts.cert_signer_factory_class=com.yahoo.athenz.zts.cert.impl.crypki.JavaCrypkiCertSignerFactory
athenz.zts.java_crypki_factory_class=io.athenz.server.aws.common.cert.impl.AwsKmsCrypkiSignerFactory
```

Without that factory class, ZTS keeps using the original HTTP Crypki client.

Optional in-process backends:

| Backend | Factory | Library |
|---|---|---|
| Remote Go Crypki (HTTP) | `com.yahoo.athenz.crypki.http.HttpCrypkiSignerFactory` | this jar |
| AWS KMS | `io.athenz.server.aws.common.cert.impl.AwsKmsCrypkiSignerFactory` | athenz-server-aws-common |
| AWS CloudHSM | `io.athenz.server.aws.common.cert.impl.AwsCloudHsmCrypkiSignerFactory` | athenz-server-aws-common |
| GCP KMS | `io.athenz.server.gcp.common.cert.impl.GcpKmsCrypkiSignerFactory` | athenz-server-gcp-common |

Environment-specific wiring (account, key alias, CA PEM path) belongs in the
deploying repo, not this module.

## Workflow

1. A service (SIA) sends a CSR to ZTS.
2. ZTS authenticates the instance and checks the CSR (domain, SAN, SPIFFE).
3. ZTS calls `CertSigner.generateX509Certificate(...)`.
4. `CrypkiRequestFactory` picks the key id, caps validity, and maps key usage
   to Crypki EKU integers (`client` → 2, `codeSigning` → 3, `timestamping` → 8).
5. The selected `CrypkiSigner` mints the leaf:
   - **HTTP:** POST `/sig/x509-cert/keys/{keyId}` on Go Crypki; GET for the CA.
   - **KMS:** `X509CertificateMinter` builds the TBS certificate; `KmsClient.sign`
     produces the signature. Both the KMS key and the CA cert come from the
     entry in `athenz.crypki.kms.ca_cert_map_path` for the signer key id.
   - **HSM:** same minter, but `HsmClient.getSigningKey(keyId)` supplies a
     `SigningKey` whose private key never leaves the module. The CA comes
     from `athenz.crypki.hsm.ca_cert_path`, or from the per-key map when
     `x509CertSignerKeyId` is set.
6. ZTS returns the leaf PEM plus the CA PEM to the client.

## What changed from the Go library

Go Crypki (`theparanoids/crypki`) is a **signing service**. This module is a
**signer library** that ZTS embeds.

| | Go Crypki | Java `athenz-crypki` |
|---|---|---|
| Form | Standalone daemon (REST + gRPC v3) | In-process jar used by ZTS |
| Callers | ZTS, SSHCA, and other HTTP/gRPC clients | ZTS `CertSigner` and `SSHSigner` |
| Certificates | X.509 and SSH | X.509 and SSH |
| Key custody | PKCS#11 / HSM inside the Go process | Pluggable: remote Go Crypki, KMS, or HSM |
| HTTP API | Owns `/sig/x509-cert/keys/...` | Optional client of that API (`HttpCrypkiSigner`) |
| Cloud KMS | Not in-tree | AWS/GCP clients in the existing cloud common modules |
| ZTS config | `HttpCertSignerFactory` + `athenz.zts.certsign_base_uri` | Unchanged unless `cert_signer_factory_class` is `JavaCrypkiCertSignerFactory` |

Compatibility kept on purpose:

- Existing ZTS `HttpCertSigner` / `HttpCertSignerFactory` stay as they are.
  In-process backends require `JavaCrypkiCertSignerFactory`.
- Request shape (key meta, CSR, EKU ints, validity seconds, priority) matches
  the Go `/sig/x509-cert` contract.
- Soft-fail HTTP behavior is unchanged: `sign()` may return `null` instead of
  throwing, same as the old ZTS client.

Intentionally not ported:

- A Java clone of the Go HTTP/gRPC server (no v3 facade unless a non-ZTS
  caller appears)
- Cloud SDK types inside `athenz-crypki` itself

## Configuration

HTTP (Go Crypki) — same properties as before:

- `athenz.zts.certsign_base_uri`
- `athenz.zts.certsign_connect_timeout`
- `athenz.zts.certsign_request_timeout`
- `athenz.zts.certsign_retry_count`
- `athenz.zts.certsign_max_expiry_time`
- `athenz.zts.certsign_provider_keys_fname`

KMS / HSM:

- `athenz.crypki.kms.ca_cert_map_path` (**required**, JSON object). Every signer key id that ZTS may use needs an entry with both values: `"<athenz signer key id>": { "keyId": "<cloud key>", "caCertPath": "<ca pem>" }`. `keyId` is an AWS ARN, UUID or alias, or a full GCP CryptoKeyVersion resource name. For AWS, use a key ARN or UUID for `keyId`. If you use an alias, repointing it requires updating the CA PEM and restarting ZTS. An id with no entry is rejected.
- `athenz.crypki.kms.key_id` (**required**). The default Athenz signer key id, used when the request has none or sends the generic `x509-key`. It must be a key in the map, otherwise startup fails. If the map has its own `x509-key` entry, that entry is used for `x509-key` requests instead.
- `athenz.crypki.kms.ca_cert_path` is no longer used; put each CA in the map.
- **New IAM permissions:** the signing algorithm is read from the key on first use (then cached). AWS needs `kms:GetPublicKey` in addition to `kms:Sign`. GCP needs `cloudkms.cryptoKeyVersions.viewPublicKey` in addition to `cloudkms.cryptoKeyVersions.useToSign`. Sign-only policies fail after upgrading until these are added.
- Leave `athenz.zts.x509_ca_cert_fname` unset for per-tenant CAs. If that file is set, ZTS returns it for every request before asking the signer, so clients get the default bundle with a tenant leaf. Use `athenz.zts.x509_ca_cert_keyid_fname` (`key-id:bundle-path,...`) to preload per-key CA PEMs instead. ZTS caches each signer CA until restart, so rotating a tenant CA PEM requires a ZTS restart.
- The signing algorithm is derived from the KMS key itself (RSA keys use `SHA256withRSA`; EC keys use the hash matching the curve), so it is not configurable
- `athenz.crypki.hsm.module_path` (CloudHSM default `/opt/cloudhsm/lib/libcloudhsm_pkcs11.so`)
- `athenz.crypki.hsm.slot`
- `athenz.crypki.hsm.key_label` (default `athenz-crypki-ca`)
- `athenz.crypki.hsm.pin_path` (CloudHSM PIN file: `username:password`)
- `athenz.crypki.hsm.ca_cert_path` (default CA when the key id is not in the map)
- `athenz.crypki.hsm.ca_cert_map_path` (optional JSON: Athenz signer key id → CA PEM path, or `{ "keyId": "<hsm-label>", "caCertPath": "<pem>" }`. Unlike KMS, the generic `x509-key` (or an empty id) always selects `athenz.crypki.hsm.key_label` and the default CA, even if the map has an `x509-key` entry; `athenz.crypki.kms.key_id` is not used.)

AWS CloudHSM signing keys are label-only (no PKCS#11 certificate object).
Put `cloudhsm-jce-*.jar` on the ZTS classpath so
`AwsCloudHsmCrypkiSignerFactory` can load the key by label. SunPKCS11
alone will not see those keys.

## SSH certificates

`CrypkiSSHSigner` issues OpenSSH host and user certificates in process. The
CA key stays in the KMS or HSM. It is only used when one of these factories is
configured; it is independent of the X.509 signer and its settings:

| Backend | `athenz.zts.ssh_signer_factory_class` |
|---|---|
| AWS KMS | `io.athenz.server.aws.common.cert.impl.AwsKmsSSHSignerFactory` |
| AWS CloudHSM (needs the CloudHSM JCE jar) | `io.athenz.server.aws.common.cert.impl.AwsCloudHsmSSHSignerFactory` |
| GCP KMS | `io.athenz.server.gcp.common.cert.impl.GcpKmsSSHSignerFactory` |

Settings:

- `athenz.crypki.ssh.key_map_path` (**required**). JSON file with the CA keys for each certificate type:
  ```
  {
    "host": { "default": "<key>", "<sshCertSignerKeyId>": "<key>" },
    "user": { "default": "<key>" }
  }
  ```
  `<key>` is an AWS key ARN, UUID or alias, a full GCP CryptoKeyVersion name, or a CloudHSM label. `default` is used when the domain or service has no `sshCertSignerKeyId`. An id without an entry is rejected.
  An id sent by the client in an instance register or refresh request is only used if neither the domain nor the service has one, and it is listed in `athenz.zts.ssh_cert_signer_key_id_list`. Otherwise it is ignored. The list applies to both host and user certificates, so do not include an id if clients must not choose that CA.
- `athenz.crypki.ssh.user_cert_expiry_mins` (default 720, 12 hours)
- `athenz.crypki.ssh.host_cert_expiry_mins` (default 10080, 7 days)
- `athenz.crypki.ssh.host_key_id_suffix` (default empty). Appended to the key id of host certificates.
- `athenz.crypki.ssh.user_key_id_hw_key` (default false). Value of `isHWKey` in the key id of user certificates. ZTS does not verify where the private key is, so only set it to true if the hosts require it and all user keys are hardware backed or treated as such.
- `athenz.crypki.ssh.authz_resource_prefix` (default `aws.`)
- `athenz.crypki.ssh.user_authz_domain` (no default). Domain with the policies that control who can request which user. User certificates are denied without it.
- `athenz.crypki.ssh.request_authorizer_class` (default `DefaultSSHRequestAuthorizer`)
- `athenz.crypki.hsm.pin_path` (CloudHSM only)

CA keys can be RSA (PKCS#1 v1.5) or EC P-256, P-384 and P-521. The KMS
permissions are the same as for X.509: sign and get public key. All keys in the
map are loaded at startup, and ZTS does not start if one of them is missing or
not supported. The sign permission is only checked by the first signature.

Authorization: the default authorizer requires the `ssh_request` action on
`<user authz domain>:aws.ssh_user.<user>` for each user in the request, or on
`<principal domain>:aws.ssh_host.<service>` for a host that has an SSH
certificate record. A user name such as `root` is valid on every host that
trusts the CA, so only CA operators should administer the user authz domain.
The record only has the certificate principals and not the `keyIdPrincipals`
of the request. Start with an empty SSH record store when switching to this
signer from another one; hosts are added back on their next refresh. Host certificates requested during an instance register or
refresh are validated by ZTS instead. For other rules implement
`SSHRequestAuthorizer`, which can also change the principals and sources.

Request handling:

- Legacy ssh `csr` values are converted by ZTS into certificate request data. The principals of a host csr must pass the same checks as those in a certificate request, otherwise the request fails.
- IP addresses in a host certificate must be attested: the private IP address from the provider or the client IP address of the request. This does not depend on `athenz.zts.ssh_cert_validate_ip`.
- DNS names in a host certificate that are not attested by the provider, for example the `<service>.<domain>.<cloud domain>` names added by SIA, are validated by the hostname resolver. Without `athenz.zts.hostname_resolver_factory_class` only requests with attested principals are accepted.
- The requester in the key id is the authenticated principal, or the service of the instance during a register or refresh. The IP address in the key id is the client IP address that ZTS has seen. The `requestor`, `origin`, `transId` and `keyIdPrincipals` in the request are ignored: the key id has the certificate principals and a transaction id set by the signer. In the key id of host certificates any character other than letters, digits and `._:/@-` is replaced with `_`.
- User names are converted to lower case before they are authorized and signed.
- A public key and at least one principal are required. Key pairs are never generated and `touchPublicKey` is rejected.
- For user certificates `sources` becomes the `source-address` option. It must only have IP addresses and CIDR blocks. `command` becomes `force-command`, and such a certificate does not allow agent, port or X11 forwarding, or running `~/.ssh/rc`. Host certificates support neither.
- `destinations`, `caPubKeyAlgo` and `clientInfo` are ignored.
- ZTS caches the CA public keys, so changing a CA key requires a restart.
