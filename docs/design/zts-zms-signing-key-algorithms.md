# ZTS/ZMS: Support RSA-3072 and EC P-384 Server Signing Keys - Design Document

**Date:** December 2026
**Status:** Proposed (revision 2)
**Components:** `libs/java/auth_core`, ZTS Server, ZMS Server, `libs/java/syncer_common`, Java ZPE
**Supersedes:** `docs/design/zts-signing-key-algorithms.md` (revision 1, in the `athenz` repo)

Line numbers refer to `master` at `19541b182` ("add support for ml-dsa keys").

---

## 1. Overview

ZTS signs access tokens, ID tokens and JWS policy data with its server private key. ZMS signs
domain data (`SignedDomain` and `JWSDomain`) with its own server private key. Both load the key
through a `PrivateKeyStore` and wrap it in `ServerPrivateKey`.

Today the only combinations that work end to end are **RSA-2048 + RS256** and
**EC P-256 + ES256**. This document covers what is needed to support:

| Key | JWS `alg` | Digest | Status today |
|---|---|---|---|
| RSA-3072 | RS256 (default) or RS384 (opt-in) | SHA-256 / SHA-384 | RS256 works, but untested and undocumented. RS384 not supported |
| EC P-384 | **ES384** | SHA-384 | **Broken** (details in section 3) |
| EC P-521 | **ES512** | SHA-512 | **Broken**. Same code path as P-384, so it is included at no extra cost |
| RSA-4096 | RS256 (default) or RS512 (opt-in) | SHA-256 / SHA-512 | RS256 works, but untested and undocumented. RS512 not supported |

### 1.1 Changes since revision 1

Revision 1 was written before the ML-DSA commit (`19541b182`). That commit added ML-DSA
support to `Crypto.sign`/`Crypto.verify` (`Crypto.isMlDsa`, `Crypto.java:252`, and an early
return in `getSignatureAlgorithm`, `Crypto.java:262`). It did not touch `ServerPrivateKey` or
any server signing path. Revision 2 adds:

1. **ML-DSA handling in `ServerPrivateKey`.** Today every non-RSA key is labelled `ES256`.
   Revision 1 proposed mapping every non-EC key to `RS256`. With ML-DSA now accepted by
   `Crypto.sign`, both are wrong: an ML-DSA server key would sign successfully under a false
   `alg`. Revision 2 rejects ML-DSA (and any other non-RSA/EC key) as a server signing key
   (section 4.1).
2. **Parameter-less EC keys.** HSM or PKCS#11 backed `PrivateKeyStore` implementations may return
   EC keys that do not implement `java.security.interfaces.ECPrivateKey`. Revision 1 would fail
   startup for these. Revision 2 falls back to today's behaviour (`ES256`) with a warning.
3. **More ZMS JWS domain verifiers.** Besides ZTS (`DataStore.validateJWSDomain`,
   `DataStore.java:445`), `syncer_common` (`DomainValidator.java:68`) also verifies ZMS JWS
   domains through `Crypto.validateJWSDocument`. Both must run the new auth_core before ZMS
   switches to an EC P-384 key (section 6).
4. **Compatibility analysis** (section 5).
5. **Existing fixtures.** auth_core already has an RSA-4096 key (`unit_test_jwt_private.key`) and
   a P-384 key (`unit_test_ec_private_param_secp384r1.key`).

### 1.2 Decisions

| # | Decision | Choice |
|---|---|---|
| D1 | JWS `alg` for EC keys | Derived from the curve, as RFC 7518 section 3.4 requires (P-256 to ES256, P-384 to ES384, P-521 to ES512). Not configurable. |
| D2 | JWS `alg` for RSA keys | Controlled by `athenz.auth.private_key_store.rsa_use_rs256` (section 4.1). **Default `true`: `RS256` for every key size**, which RFC 7518 allows for any modulus of 2048 bits or more, so existing validators keep working. When `false`, the `alg` follows the modulus: below 3072 bits `RS256`, 3072-4095 bits `RS384`, 4096 bits and above `RS512`. The digest and the modulus size are independent. Signing cost depends on the modulus (the private-key operation), not the digest, so the switch exists for compliance profiles, not performance. |
| D1a | Why EC differs from RSA | ECDSA works with any digest on any curve, but JOSE (RFC 7518 section 3.4) binds each `ES*` identifier to one curve, and Nimbus and go-jose enforce that. JWS objects must use the matching digest. Proprietary formats, which have no `alg`, keep SHA-256 (D3). |
| D3 | Proprietary formats (RoleToken, NToken, `DomainSignedPolicyData`, ZMS `SignedDomain`) | Keep SHA-256 for every key type. These formats carry no algorithm identifier and every verifier hardcodes SHA-256. |
| D4 | Unsupported keys (secp256k1, brainpool, ML-DSA, others) | Fail at `ServerPrivateKey` construction, so ZTS/ZMS refuse to start with a clear error instead of issuing invalid JWS objects. |
| D5 | Keys that hide their parameters (HSM/PKCS#11) | EC: keep `ES256` and log a warning (today's behaviour). RSA: `RS256` in the default mode; when `rsa_use_rs256=false`, fail at construction, because the JWKS derives the RSA `alg` from the public key size and the signer cannot match it without knowing that size. |

---

## 2. Signing and verification paths

### 2.1 Signers

| # | Object | Code | How the `alg` and digest are chosen |
|---|---|---|---|
| S1 | ZTS access, ID, JAG tokens, JWT-SVIDs, OIDC ID tokens | `ZTSImpl` (`:2553`, `:3142`, `:3306`, `:3489`, `:3653`, `:3924`, `:4138`, `:4164`, `:5482`, `:5585`, `:6846`) via `getSignedToken(key, kid, alg)` and Nimbus | `ServerPrivateKey.getAlgorithm()` |
| S2 | ZTS JWS signed policy data | `ZTSImpl.signJwsPolicyData` (`:1789-1797`), hand-rolled JWS | Header from `getAlgorithm()`, signature hardcoded `Crypto.SHA256`, P1363 only when `alg == ES256` |
| S3 | ZTS policy bundle signature | `PolicyBundleArchiveBuilder` (`:165-179`) | Same pattern as S2, P1363 always for ES256 |
| S4 | ZMS JWS domain | `ZMSImpl` (`:8983-8991`) | Same pattern as S2 |
| S5 | ZTS instance provider attestation JWTs | `InstanceProviderManager.java:194` to `InstanceZTSProvider.setPrivateKey` | `getAlgorithm()` |
| S6 | Proprietary objects (RoleToken, NToken, `DomainSignedPolicyData`, ZMS `SignedDomain`) | `Crypto.sign(msg, key)` | SHA-256 (D3) |

### 2.2 Publishing

- ZTS JWKS (`/oauth2/keys`, `/v1/oauth2/keys`, Athenz JWK config) is built by
  `DataStore.getJWK` (`DataStore.java:733-755`). EC `crv` is correct for every curve, but
  `alg` is hardcoded to `ES256`. RSA is `RS256`, and `n`/`e` encoding works for any modulus.
- OIDC metadata `*_signing_alg_values_supported` comes from `getAlgorithm()`
  (`ZTSImpl.java:621-633`).

### 2.3 Verifiers

| Verifier | Object | Path |
|---|---|---|
| ZTS `DataStore.validateJWSDomain` (`:445`) | ZMS JWS domain | `Crypto.validateJWSDocument` |
| `syncer_common` `DomainValidator.validateJWSDomain` (`:68`) | ZMS JWS domain | `Crypto.validateJWSDocument` |
| Java ZPE `ZpeUpdPolLoader.getJWSPolicyData` (`:338-357`) | ZTS JWS policy | `Crypto.validateJWSDocument`, P1363 first and then DER |
| Java auth_core `AccessToken`/`IdToken` | ZTS JWTs | Nimbus with `JwtsHelper`, which already allows RS/ES 256/384/512 |
| Go ZPU, Go `athenzutils` | ZTS JWS policy, JWTs | go-jose, all RS/ES algorithms |
| Third-party (Envoy `jwt_authn`, gateways) | ZTS JWTs | Must be inventoried. Many pin `["ES256"]` or `["RS256"]`. |

`Crypto.validateJWSDocument` (`Crypto.java:1664`) maps the header `alg` to a digest with
`getDigestAlgorithm` (already handles ES384/ES512/RS384/RS512). It then calls
`Crypto.verify`, which calls `getSignatureAlgorithm(keyAlg, digest)` (`Crypto.java:260`). That
method only knows SHA1 and SHA256 for RSA/EC and throws `NoSuchAlgorithmException` for
SHA384/SHA512.

---

## 3. Gap analysis

### 3.1 RSA-3072 / RSA-4096

With the default (`rsa_use_rs256=true`) there is no production code gap. `ServerPrivateKey`
returns `RS256`, every signer uses SHA-256, and JWKS encoding handles any modulus size. The
work is tests, a signing performance check (RSA-3072 signing costs roughly 3x RSA-2048,
RSA-4096 roughly 6-8x) and documentation.

The opt-in RS384/RS512 mode has the same gaps as EC P-384: the hand-rolled JWS signers
hardcode SHA-256, `Crypto.getSignatureAlgorithm` cannot verify SHA-384/512, and the JWKS
hardcodes `alg: RS256`. The same fixes (sections 4.2-4.6) cover both.

### 3.2 EC P-384 / P-521

What happens today with a P-384 key:

| Path | Today | Why |
|---|---|---|
| S1, S5 JWTs | **Fails** (`getSignedToken` returns `null`) | Nimbus `ECDSASigner` rejects `ES256` with a P-384 key |
| S2 JWS policy, P1363 requested | **Fails** | `convertSignatureFromDERToP1363Format(sig, SHA256)` copies 48-byte components into 32-byte slots, so `safeCopyByteArray` throws |
| S2 JWS policy, DER requested | Works with Java ZPE, fails with go-jose | Header says ES256, signature is SHA256withECDSA on P-384. Java `Crypto.verify` accepts it; go-jose requires a P-256 key for ES256 |
| S3 policy bundle | **Fails** | Always P1363, same as above |
| S4 ZMS JWS domain (ZTS and syncers request DER) | Works with ZTS and syncers | Same as S2 DER |
| S6 proprietary | Works | No `alg` in the format |
| JWKS | **Wrong** | `alg: ES256` on a P-384 key. Nimbus `JWKMatcher.forJWSHeader` drops any JWK whose `alg` differs from the token's, so a correctly labelled ES384 token can never be matched |
| Verifying ES384 JWS documents | **Fails** | `Crypto.getSignatureAlgorithm` has no SHA384/SHA512 mapping |

### 3.3 Unsupported keys

| Key | Today |
|---|---|
| secp256k1, brainpool | Loads as `ES256`. JWTs fail, JWS documents carry a false `alg`, proprietary objects work. |
| ML-DSA (since `19541b182`) | Loads as `ES256`. JWTs fail. JWS documents are signed with ML-DSA under an `ES256` header, and `Crypto.validateJWSDocument` accepts them because `getSignatureAlgorithm` ignores the digest for ML-DSA keys. Proprietary objects work. |

---

## 4. Implementation

All changes fit in one PR. Section 5.4 explains why the release may still be split.

### 4.1 auth_core: `ServerPrivateKey`

`libs/java/auth_core/src/main/java/com/yahoo/athenz/auth/ServerPrivateKey.java`

```java
public static final String PROP_RSA_USE_RS256 = "athenz.auth.private_key_store.rsa_use_rs256";

public ServerPrivateKey(final PrivateKey key, final String id) {
    this.key = key;
    this.id = id;
    this.algorithm = resolveJwsAlgorithm(key,
            Boolean.parseBoolean(System.getProperty(PROP_RSA_USE_RS256, "true")));
}

static String resolveJwsAlgorithm(final PrivateKey key, boolean rsaUseRS256) {
    final String keyAlgorithm = key.getAlgorithm();
    if (RSA.equalsIgnoreCase(keyAlgorithm)) {
        if (rsaUseRS256) {
            return JWSAlgorithm.RS256.getName();
        }
        if (!(key instanceof RSAKey rsaKey)) {
            throw new IllegalArgumentException("RSA server key does not expose its modulus, "
                    + PROP_RSA_USE_RS256 + " must be set to true");
        }
        return Crypto.getRSAJwsAlgorithm(rsaKey.getModulus().bitLength());
    }
    if (Crypto.EC.equalsIgnoreCase(keyAlgorithm) || ECDSA.equalsIgnoreCase(keyAlgorithm)) {
        if (!(key instanceof ECPrivateKey ecKey) || ecKey.getParams() == null) {
            LOG.warn("EC server key does not expose its curve, assuming P-256/ES256");
            return JWSAlgorithm.ES256.getName();
        }
        final Curve curve = Curve.forECParameterSpec(ecKey.getParams());
        if (Curve.P_256.equals(curve)) {
            return JWSAlgorithm.ES256.getName();
        } else if (Curve.P_384.equals(curve)) {
            return JWSAlgorithm.ES384.getName();
        } else if (Curve.P_521.equals(curve)) {
            return JWSAlgorithm.ES512.getName();
        }
        throw new IllegalArgumentException("Unsupported EC curve for server signing key: " + curve);
    }
    throw new IllegalArgumentException("Unsupported server signing key algorithm: " + keyAlgorithm);
}

public String getDigestAlgorithm() {
    return Crypto.getDigestAlgorithm(algorithm);
}
```

- **`athenz.auth.private_key_store.rsa_use_rs256`** (default `true`) is read in auth_core, so
  ZTS and ZMS share it and every `PrivateKeyStore` picks it up with no code changes. Each
  server reads it when it loads its keys, so changing it needs a restart.
- The thresholds use `>=`, so odd sizes (for example 2047-bit test keys, or 8192-bit keys)
  map predictably. RSA-2048 is always `RS256`.
- With `rsa_use_rs256=false`, an RSA key that does not expose its modulus (for example a
  PKCS#11 key that does not implement `RSAKey`) is rejected rather than silently signing with
  `RS256`. Those deployments must keep the default mode.
- `Curve.forECParameterSpec` identifies named curves by their parameters. Field size alone is
  not enough, because secp256k1 is also 256-bit.
- The constructor signature is unchanged, so every `PrivateKeyStore` (`FilePrivateKeyStore`,
  `PrivateKeyStoreUtil`, `S3PrivateKeyStore`, `KubernetesSecretPrivateKeyStore`, third-party
  stores) picks up the change with no code edits.
- ML-DSA keys fall into the final `throw`. ML-DSA JWS signing is out of scope (section 9).

### 4.2 auth_core: `Crypto`

`libs/java/auth_core/src/main/java/com/yahoo/athenz/auth/util/Crypto.java`

1. Add constants `RSA_SHA384`, `RSA_SHA512`, `ECDSA_SHA384`, `ECDSA_SHA512`, `ES384`, `ES512`,
   `RS384`, `RS512`.
2. Extend `getSignatureAlgorithm(keyAlgorithm, digestAlgorithm)` (`:260`) with SHA384 and
   SHA512 inside the existing `case RSA` and `case ECDSA/EC` arms. Leave the ML-DSA early
   return (`:262`) before the `switch` unchanged.
3. Add `public static boolean isECDSAJwsAlgorithm(String alg)` (true for ES256/ES384/ES512).
4. Add the key and JWK algorithm helpers shared by `ServerPrivateKey` and the ZTS JWKS, so the
   signer and the published JWKS use one definition. `Crypto` keeps no dependency on
   `ServerPrivateKey`; the property value is passed in.
   - `getRSAJwsAlgorithm(int modulusBits)`: RS256 below 3072 bits, RS384 below 4096, else RS512.
   - `getRSAJwkAlgorithm(int modulusBits, boolean rsaUseRS256)`: the `alg` to publish, or `null`
     to omit it (section 4.5).
   - `getECJwsAlgorithm(String rfcCurveName)`: P-256/P-384/P-521 to ES256/ES384/ES512, else `null`.
   - `getECCoordinateBytes(BigInteger, int size, boolean rfc)`: left-pads RFC-mode coordinates to
     the curve field width (section 4.5).

`getDigestAlgorithm` (`:190`) and `getSignatureExpectedSize` (`:209`) already handle
ES384/ES512, so the DER/P1363 conversion needs no change.

### 4.3 ZTS: JWS policy data (S2)

`ZTSImpl.java:1794-1798`

```java
final String digest = privateKey.getDigestAlgorithm();
byte[] signature = Crypto.sign(Bytes.concat(encodedProtectedHeader, PERIOD, encodedPolicyData),
        privateKey.getKey(), digest);
if (signatureP1363Format && Crypto.isECDSAJwsAlgorithm(privateKey.getAlgorithm())) {
    signature = Crypto.convertSignatureFromDERToP1363Format(signature, digest);
}
```

The `signatureP1363Format` request flag keeps its meaning.

### 4.4 ZTS: policy bundle signature (S3)

`PolicyBundleArchiveBuilder.java:173-180`: same change. P1363 stays mandatory for every ES*
algorithm (RFC 7515 appendix A.3).

### 4.5 ZTS: JWKS `alg`

`DataStore.java:744-755`: compute the RFC curve name once and derive `alg` from it
(P-256 to ES256, P-384 to ES384, P-521 to ES512). Omit `alg` for any other curve; RFC 7517
section 4.4 makes it optional.

For RSA, `alg` stays `RS256` while `rsa_use_rs256=true`. When it is `false`:

- keys below 3072 bits keep `alg: RS256`, since they sign with RS256 in both modes, and
- keys of 3072 bits or more are published **without** `alg` (`Crypto.getRSAJwkAlgorithm`).

The second rule is deliberate. The JWKS is built from the public keys registered in ZMS, which
carry no algorithm metadata, so ZTS cannot tell an RSA-3072 key that still has unexpired RS256
tokens from one that has always signed RS384. Labelling every such key `RS384` would break
those RS256 tokens, because Nimbus `JWKMatcher.forJWSHeader` only selects JWKs whose `alg`
equals the token's `alg` **or is unset**. Omitting `alg` lets RS256 and RS384/RS512 tokens
from the same key validate side by side. Storing a per-key algorithm would need a new field on
ZMS public key entries; that is out of scope (section 9).

EC coordinates in RFC mode are left-padded to the curve's field width (32, 48 or 66 bytes),
as RFC 7518 section 6.2.1.2 requires. `Crypto.toIntegerBytes` produces the minimal width, which
for P-521 is shorter than 66 bytes for about half of all keys (and for about 1 in 128 P-256
and P-384 keys). Strict consumers such as go-jose reject short coordinates. Non-RFC mode keeps
the existing encoding.

**Every ZTS in a fleet must use the same `rsa_use_rs256` value.** Each ZTS publishes all keys
registered on `sys.auth.zts`, not only its own. Suppose ZTS-A has `false` and signs RS384 with a
3072-bit key, while ZTS-B has `true` and publishes that same key as `alg: RS256`. Clients that
fetched the JWKS from ZTS-B cannot validate ZTS-A's tokens. RSA-2048 keys are not affected;
they are `RS256` either way. Section 6.1 describes how to change the value safely.

### 4.6 ZMS: JWS domain (S4)

`ZMSImpl.java:8988-8992`: same change as section 4.3. `SignedDomain` and the other proprietary
signatures stay on SHA-256 (D3).

### 4.7 No code change needed

- S1 JWTs, S5 instance provider JWTs and OIDC metadata all read `getAlgorithm()`.
- ZTS `DataStore.validateJWSDomain`, `syncer_common` `DomainValidator` and Java ZPE get
  ES384/ES512 and RS384/RS512 verification from the section 4.2 change. ZPE can optionally reuse `Crypto.isECDSAJwsAlgorithm`
  in `isESAlgorithm`.

### 4.8 Configuration and documentation

New property, read by both ZTS and ZMS:

| Property | Default | Meaning |
|---|---|---|
| `athenz.auth.private_key_store.rsa_use_rs256` | `true` | `true`: RSA keys of every size sign JWS objects with `RS256`. `false`: the `alg` follows the modulus (below 3072 bits `RS256`, 3072-4095 bits `RS384`, 4096 bits and above `RS512`). EC keys always follow the curve and ignore this property. Proprietary formats always use SHA-256. |

- `servers/zts/conf/zts.properties`, `servers/zms/conf/zms.properties`: add the property
  (commented out, with the default), and document that the EC key may be P-256, P-384 or P-521
  with the matching `alg`. Include the fleet-wide consistency requirement from section 4.5.
- `docs/private_key_store.md` / key rotation guide: add the rollout order in section 6, and the
  steps for turning `rsa_use_rs256` off (section 6.1).
- Release notes: the items in section 5.2.

---

## 5. Compatibility

### 5.1 Unchanged

- **RSA keys of any size and EC P-256 keys** produce byte-identical output: the same `alg`, the
  same digest, the same P1363/DER handling and the same JWKS entries. This covers every
  deployment that works today. For RSA this holds because `rsa_use_rs256` defaults to `true`.
- **Public API is additive.** The `ServerPrivateKey` constructor signature is unchanged.
  `getDigestAlgorithm()`, the new `Crypto` constants and helpers (`getRSAJwsAlgorithm`,
  `getRSAJwkAlgorithm`, `getECJwsAlgorithm`, `getECCoordinateBytes`) and
  `isECDSAJwsAlgorithm` are new. `getSignatureAlgorithm` is package-private.
- **Setting `rsa_use_rs256=false` is an opt-in change, not a code-level break.** It changes the
  `alg` for RSA-3072 and larger keys only, and needs the same validator upgrades as an EC P-384
  key (section 6.1).
- **Verifiers only widen.** New auth_core accepts everything old auth_core accepted, so new
  clients against old servers have no issue.
- **Paths that are broken today** (P-384 JWTs, P1363 JWS policies, policy bundles, go-jose
  validation) start working. No one can depend on their current behaviour.

### 5.2 Breaking changes

These only affect deployments that already run a non-P-256 EC key or an unsupported key type.

| # | Who is affected | Change | Effect if not handled |
|---|---|---|---|
| B1 | **ZMS running a P-384/P-521 key today** | JWS domains change from `ES256` + SHA-256 to `ES384`/`ES512` + SHA-384/512 | ZTS and syncers on old auth_core fail `validateJWSDomain`. ZTS stops picking up domain changes (`domain_validation_failure` metric). **Highest impact.** |
| B2 | ZTS running a P-384/P-521 key for JSON web objects, consumed by Java ZPE in DER mode | JWS policies change from `ES256` + SHA-256 to `ES384`/`ES512` | Old ZPE clients reject the new policies and keep their last good policy files until those expire |
| B3 | ZTS running a P-384/P-521 key | JWKS `alg` and OIDC `*_signing_alg_values_supported` change from `ES256` to `ES384`/`ES512` | Clients that build allow-lists from discovery metadata see a different value. The old value was false. |
| B4 | ZTS/ZMS running secp256k1, brainpool, ML-DSA or any other non-RSA/EC key | Constructor throws | **Server fails to start.** Today it starts and proprietary signing works. With ML-DSA on ZMS, JWS domains even verify today (section 3.3). |
| B5 | Third-party `InstanceProvider` implementations that ignore `sigAlg` and assume ES256 | They now receive `ES384`/`ES512` with a P-384/P-521 key | They were already failing with P-384 keys, so no practical regression |

The same verifier-before-signer ordering applies to an admin who sets `rsa_use_rs256=false`
with an RSA-3072/4096 key. That is a configuration choice rather than an upgrade side effect,
so it is covered in section 6.1 rather than listed here.

### 5.3 Mixed-version matrix (EC P-384 key in use)

| Signer | Verifier | Result |
|---|---|---|
| old ZMS | new ZTS/syncer | OK (ES256 + SHA-256, verifies as today) |
| **new ZMS** | **old ZTS/syncer** | **Fails (B1)** |
| new ZMS | new ZTS/syncer | OK |
| old ZTS (DER) | new ZPE | OK |
| **new ZTS** | **old ZPE** | **Fails (B2)** |
| new ZTS | new ZPE, Go ZPU, Nimbus, go-jose | OK |

With RSA keys (with `rsa_use_rs256=true`) or P-256 keys, every combination works. With
`rsa_use_rs256=false` and an RSA-3072/4096 key, the table is the same as for P-384, with
RS384/RS512 in place of ES384/ES512. "Old" there means verifiers without the section 4.2 change.

### 5.4 Mitigation

- **Release notes** must state that deployments with a P-384/P-521 ZMS key upgrade ZTS and the
  syncers before ZMS, and deployments with a P-384/P-521 ZTS key upgrade Java ZPE clients before
  ZTS.
- **Optional two-release split** if that is not acceptable: release N ships the verifier side
  (section 4.2 only). Release N+1 ships the signer side (sections 4.1, 4.3-4.6). This removes
  B1 and B2 for anyone who upgrades one release at a time.
- B4 is intentional (D4). See open question 1.

---

## 6. Rollout

The ZTS and ZMS keys cannot be dual-signed, so order matters.

1. **Upgrade validators.** Java ZPE clients, auth_core-based resource servers, `syncer_common`
   deployments. Widen third-party validator allow-lists to include the new `alg`.
2. **Deploy the new ZTS, syncers and ZMS with the existing keys.** No-op for RSA and P-256
   keys. Confirm `/oauth2/keys` is unchanged.
3. **Publish the new public keys** with **new key ids** in two places:
   - **`athenz.conf` on every ZTS** (`ztsPublicKeys` and `zmsPublicKeys`), followed by a rolling
     restart. ZTS reads this file only at startup (`DataStore.loadAthenzPublicKeys`, called from
     the constructor). It is the source of `/oauth2/keys` (the OIDC `jwks_uri`) and of the ZMS
     keys ZTS uses to verify JWS domains (`zmsPublicKeyCache`). Syncers read the ZMS keys from
     their own configuration and need the same update.
   - **`sys.auth.zts` / `sys.auth.zms` service public keys**, which feed the Athenz JWK config
     (refreshed every `athenz.zts.jwk_update_interval_hours`, default 24h) and other consumers
     that look keys up in ZMS.

   Never reuse a kid across algorithms, because validators cache by kid.
4. **Wait for propagation.** Confirm the new kid appears in `/oauth2/keys` on every ZTS with the
   correct `alg`/`crv`, then wait for client JWKS cache TTLs.
5. **Switch ZMS first**, then confirm the ZTS `domain_validation_failure` metric stays flat.
   **Then switch ZTS** (`athenz.auth.private_key_store.private_ec_key` or `private_rsa_key`
   and its `_id`). Use a rolling restart; both kids validate during the roll.
6. **Retire the old keys** after the longest-lived artifact signed with them has expired
   (access/ID token lifetime, RoleToken lifetime, policy file and bundle expiry). Remove them
   from `athenz.conf` (another restart) and from `sys.auth.zts` / `sys.auth.zms`. Retiring an
   old ZMS key makes ZTS refetch any locally cached domain still signed with it.

Rollback is the reverse of step 5. Keep the old public keys published until step 6.

### 6.1 Turning `rsa_use_rs256` off

Once every ZTS runs with `false`, the JWKS publishes RSA-3072/4096 keys without `alg`
(section 4.5), so old RS256 tokens and new RS384/RS512 tokens from the same key both validate.
The risk is only **during the rolling restart**: a ZTS that still runs with `true` publishes
RSA-3072/4096 keys as `alg: RS256`. A client that cached that JWKS rejects RS384/RS512 tokens
until it refreshes. So the goal is that nobody signs RS384/RS512 until every ZTS publishes
the new JWKS and client caches have refreshed.

**Case A: the current signing key is below 3072 bits** (the usual case, rotating from RSA-2048):

1. Upgrade validators (step 1 above) and widen allow-lists to include `RS384`/`RS512`.
2. Publish the new RSA-3072/4096 public key with a **new** kid in `athenz.conf` on every ZTS
   and on `sys.auth.zts` / `sys.auth.zms` (step 3 above).
3. Set `rsa_use_rs256=false` on every ZTS and ZMS and rolling-restart them, **still signing with
   the old key**. Its algorithm stays `RS256`, so nothing changes for issued tokens. After the
   roll every ZTS publishes the new kid without `alg`. Wait for client JWKS caches to refresh.
4. Switch the signer to the new kid (ZMS first, then ZTS) as in step 5 above. Both kids validate
   throughout.

**Case B: the current signing key is already 3072 bits or larger.** Restarting a server with
`false` immediately switches that key to RS384/RS512 on that server, while servers not yet
restarted still publish it as `RS256`. To avoid the window, first rotate to a key whose
algorithm does not change (an RSA-2048 key, or move JSON web objects to the EC key), then follow
case A. Otherwise expect validation failures, bounded by the roll duration plus client JWKS
cache TTLs, for clients that fetched the JWKS from a server that had not been restarted yet.

Turning the property back on follows the same pattern in reverse: switch the signer to a
key below 3072 bits first, then roll the property change.

---

## 7. Testing

The JaCoCo 100% line coverage requirement applies to auth_core, ZTS and ZMS.

### 7.1 Fixtures

Reuse `unit_test_jwt_private.key` (RSA-4096) and `unit_test_ec_private_param_secp384r1.key`
(P-384) in auth_core. Generate the rest with the `unit_test_` prefix, plus matching public keys
(`openssl pkey -pubout`):

```
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out unit_test_rsa3072_private.pem
openssl ecparam -name secp384r1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out unit_test_ec384_private.pem
openssl ecparam -name secp521r1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out unit_test_ec521_private.pem
openssl ecparam -name secp256k1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out unit_test_ec256k1_private.pem
openssl genpkey -algorithm ML-DSA-65 -out unit_test_mldsa65_private.pem
```

### 7.2 Unit tests

| Module | Test | Cases |
|---|---|---|
| auth_core | `ServerPrivateKeyTest` | P-256/384/521 to ES256/384/512; RSA 2048/3072/4096 to RS256 with the property unset and `true`; with `false`, RSA 2048/3072/4096 to RS256/RS384/RS512; EC ignores the property; an RSA key without `RSAKey` returns RS256 when `true` and throws when `false`; secp256k1, ML-DSA and an unknown key algorithm throw; a mocked EC key without `ECPrivateKey` returns ES256; `getDigestAlgorithm` for each |
| auth_core | `CryptoTest` | `getSignatureAlgorithm` for {RSA, EC, ECDSA} x {SHA1, SHA256, SHA384, SHA512} and an unknown digest; ML-DSA mapping unchanged; sign/verify round trips; DER/P1363 round trip with 48- and 66-byte components; `validateJWSDocument` with ES384/ES512; `isECDSAJwsAlgorithm`; `getRSAJwsAlgorithm` boundaries (2047, 3071, 3072, 4095, 4096, 8192); `getRSAJwkAlgorithm` in both modes; `getECJwsAlgorithm`; `getECCoordinateBytes` padding |
| auth_core | `AccessTokenTest`, `IdTokenTest` | Sign with P-384 and RSA-3072, validate through `JwtsHelper` with a matching JWKS; negative case: a P-384 JWK labelled `ES256` is rejected; an RSA-3072 JWK without `alg` accepts both RS256 and RS384 tokens |
| ZTS | `DataStoreTest` | `getJWK` for P-256/384/521 (RFC and non-RFC); RSA 2048/3072/4096 `alg` with the property `true` (all RS256) and `false` (RS256, omitted, omitted); serialized P-256/384/521 JWKs have full-width coordinates and parse with Nimbus; `alg` omitted for an unknown curve; `validateJWSDomain` with ES384 and RS384 domains |
| ZTS | `ZTSImplTest` | Access/ID/JAG/JWT-SVID tokens with P-384, and with RSA-3072 under both property values; `signJwsPolicyData` with P1363 on and off; `getSupportedSigningAlgValues` returns ES384, and RS384 when the property is `false` |
| ZTS | `PolicyBundleArchiveBuilderTest` | Bundle signature verifies with ES384 and has the correct header `alg` |
| ZTS | `ExternalPdpTokenProcessorTest` | One P-384 case per issuance path |
| ZMS | `ZMSImplTest` | JWS domain with P-384, and with RSA-3072 under both property values, P1363 on and off |
| syncer_common | `DomainValidatorTest` | ES384 and RS384 JWS domains validate |
| instance_provider | `InstanceZTSProviderTest` | `setPrivateKey` with a P-384 key and `ES384` signs and verifies |
| Java ZPE | `ZpeUpdPolLoaderTest` | Loads ES384 JWS policies in P1363 and DER format, and an RS384 policy |

### 7.3 Interop and performance

- Go ZPU loads an ES384 policy and bundle. `zts-accesstoken -validate` accepts ES384 tokens.
  One real gateway or sidecar validates against the new JWKS.
- Benchmark per-token signing on the target JVM for P-384 (roughly 2-4x P-256) and RSA-3072
  (roughly 3x RSA-2048) before switching production keys.

---

## 8. Effort

| Item | Size |
|---|---|
| auth_core `ServerPrivateKey`, `Crypto` and tests | S |
| ZTS S2/S3/JWKS and tests | S-M |
| ZMS JWS domain and tests | S |
| syncer_common, ZPE, instance_provider tests | S |
| Docs and release notes | S |
| Validator inventory, performance test, staged rollout | Deployment dependent; usually the long pole |

---

## 9. Out of scope

- **ML-DSA as a JWS/JWT signing key.** This needs registered JOSE algorithm identifiers,
  validator support and JWKS `kty` handling. ML-DSA remains supported for X.509 certificates
  (crypki, `19541b182`).
- Per-key algorithm metadata on ZMS public key entries, which would let the JWKS label
  RSA-3072/4096 keys exactly instead of omitting `alg` (section 4.5).
- A per-key or arbitrary RSA digest setting (for example RS512 with a 3072-bit key). The opt-in
  mode derives the digest from the modulus so the JWKS can publish a matching `alg` from the
  public key alone.
- Certificate signer and SSH signer keys, and the `SelfIdentityManager` key. These are separate
  keys with separate code paths.
- Adding an algorithm identifier to the proprietary formats.
- EdDSA signing keys.

---

## 10. Open questions

1. **B4 fail-fast.** Should an unsupported key fail startup (proposed), or should ZTS/ZMS log
   an error and mark the key unusable for JSON web objects while still allowing proprietary
   signing? The second option avoids breaking anyone who runs secp256k1 or ML-DSA today, but it
   is more code and leaves a half-working configuration.
2. **Two-release split (section 5.4).** Is the release-notes ordering enough, or should the
   verifier support ship one release ahead?
3. **Validator inventory.** Which external validators consume ZTS tokens, and do they pin an
   `alg` allow-list?
4. **Fleet consistency for `rsa_use_rs256`.** Is documenting the requirement (section 4.5)
   enough, or should ZTS log a warning when the JWKS it publishes for its own signing key does
   not match the `alg` it signs with?
