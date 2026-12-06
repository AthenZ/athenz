Athenz Server AWS Common Classes
================================

Common classes used throughout Athenz Server components if server is deployed in AWS.

## Generating a CloudHSM CA certificate

`AwsCloudHsmGenCaCert` is the CloudHSM JCE version of Go crypki's
[gen-cacert](https://github.com/theparanoids/crypki/blob/main/cmd/gen-cacert/main.go).
It creates a self-signed X.509 CA certificate for a key pair that already
exists in CloudHSM. It supports RSA, EC and ML-DSA (44/65/87) keys. The
private key never leaves the HSM. The public key is read from the HSM
object that has the same label.

The flags and behavior are the same as in Go, except that the host name and
IP addresses are never included in the certificate SAN, so there are no
`-skip-hostname` / `-skip-ips` flags. If `-out` already
holds a certificate that is valid now, that certificate is printed and the
file is not replaced. Otherwise a new certificate is written to `-out` and
printed to stdout. Diagnostics go to stderr.

```
java -cp "athenz-server-aws-common.jar:<dependencies>:/opt/cloudhsm/java/cloudhsm-jce-<version>.jar" \
    io.athenz.server.aws.common.cert.impl.AwsCloudHsmGenCaCert \
    -config ca.json [-out /tmp/509_ca.crt] [-uri <san-uri>]
```

The config uses the Go `CAConfig` JSON field names. Only the fields that
this tool uses are accepted. Go's `Identifier`, `KeyType`, `SlotNumber` and
`PKCS11ModulePath` are rejected: CloudHSM JCE reads `/opt/cloudhsm/etc` itself.

```json
{
  "KeyLabel": "athenz-mldsa-ca",
  "UserPinPath": "/opt/athenz/cloudhsm.pin",
  "Country": "US",
  "Organization": "Athenz",
  "OrganizationalUnit": "Athenz CA",
  "CommonName": "Athenz ML-DSA CA",
  "ValidityPeriod": 315360000,
  "SubjectKeyId": "hash:sha256"
}
```

- `UserPinPath`: a file that contains `username:password` for the CloudHSM crypto user.
- `ValidityPeriod` is in seconds. The default is 2 years.
- Subject defaults are the same as Go: `ZZ`, `CompanyName`, `OrganizationUnitName` and `www.example.com`.
- `SubjectKeyId`: `hash:sha1` (the default), `hash:sha256`, `hex:<digits>` or `text:<string>`.
- `SignatureAlgo` (RSA and EC only) takes Go `x509.SignatureAlgorithm` values: 4/5/6 for SHA256/384/512 with RSA, 10/11/12 for ECDSA with SHA256/384/512. If it is not set, SHA-256 is used. ML-DSA keys sign with their own parameter set, and `SignatureAlgo` must not be set for them.

Otherwise the certificate has the same contents as Go `GenCACert`:
- critical basicConstraints CA:true
- a critical keyUsage
- the subject key identifier
- a SAN with the `-uri` value, only if one is given

For ML-DSA keys, keyUsage also leaves out `keyEncipherment`, as RFC 9881
requires.


## License

Copyright The Athenz Authors

Licensed under the [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
