# SIA for AWS EC2

## Configuration

SIA AWS requires a configuration file to be present in the /etc/sia/sia_config with the
following required attributes if the property does not want to use the default settings
which require the use of the EC2 instance-profile role in the name format of
`<property-domain-name>.<property-service-name>-service`:

```json
{
    "version": "1.0.0",
    "service": "property-service-name",
    "accounts": [
        {
            "domain":  "property-domain-name",
            "account": "account-aws-id"
        }
    ]
}
```

The AWS Account administrator must create an IAM Role called
`<property-domain-name>.<property-service-name>` and this role must be setup
with a trusted relationship with the role that the EC2 instance is
configured to run as.

SIA Configuration file is also required if the user wants to change the default
user/group settings that the private key is owned by. By default, the private key
is owned by user `root` and readable by group `athenz`. If the user wants to
provide access to their service identity private key to another user, it can
be accomplished by adding the user to the group `athenz`. If the user wants to
change the user and group values, a config file must be dropped with the following
optional fields:

```json
{
    "version": "1.0.0",
    "service": "property-service-name",
    "accounts": [
        {
            "domain":  "property-domain-name",
            "account": "account-aws-id",
            "user": "unix-username",
            "group": "unix-groupname"
        }
    ]
}
```

## Private Key Type and Certificate Signer

By default, SIA generates RSA 2048-bit private keys for the service and role
certificates. The `key_type` setting selects a different key type:

| Value                   | Key                          | Key file format |
|-------------------------|------------------------------|-----------------|
| `rsa` (default)         | RSA 2048-bit                 | PKCS#1          |
| `ec`                    | ECDSA P-256                  | SEC 1           |
| `ml-dsa` or `ml-dsa-65` | ML-DSA-65 (FIPS 204)         | PKCS#8          |
| `ml-dsa-44`             | ML-DSA-44 (FIPS 204)         | PKCS#8          |
| `ml-dsa-87`             | ML-DSA-87 (FIPS 204)         | PKCS#8          |

The `x509_cert_signer_key_id` setting asks ZTS to sign the service and role
certificates with a specific signer key, for example an ML-DSA CA key. The key
id must be included in the ZTS server's `athenz.zts.svc_cert_signer_key_id_list`
setting, otherwise ZTS rejects the request.

Both settings can be configured globally and overridden for each service in the
`services` map. The `x509_cert_signer_key_id` setting can also be overridden for
each role in the `roles` map. Generated role keys use the key type of the role's
service.

```json
{
    "version": "1.0.0",
    "service": "property-service-name",
    "key_type": "ml-dsa",
    "x509_cert_signer_key_id": "host_x509_ml_dsa",
    "accounts": [
        {
            "domain":  "property-domain-name",
            "account": "account-aws-id"
        }
    ]
}
```

The same values can be set with the `ATHENZ_SIA_KEY_TYPE` and
`ATHENZ_SIA_X509_CERT_SIGNER_KEY_ID` environment variables.

If the existing private key does not match the configured `key_type`, SIA
generates a new key of the configured type on the next certificate refresh.
