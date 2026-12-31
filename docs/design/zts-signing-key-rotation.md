# ZTS: Signing Key Rotation - Design Document

**Date:** December 2026
**Status:** PR 1 and PR 2 implemented
**Components:** ZTS Server (`ZTSImpl`, `store/DataStore`), `InstanceZTSProvider`, change log stores

Line numbers refer to `master` at `39e970a3e` (Athenz v1.12.54). PR 1 code is referenced by
class and method name.

---

## 1. Overview

ZTS signs access tokens, ID tokens, role tokens, JWS policy data and policy bundles with its
server private key(s) (RSA, EC; ML-DSA later). Today the private keys are loaded once at
startup and the matching public keys are published from the static `ztsPublicKeys` in
`athenz.conf`, also read once. Rotating a key therefore needs a config change and a restart
on every ZTS host.

Goal: allow periodic (e.g. daily) rotation of ZTS signing keys with no restart, as an
opt-in feature. The work is split into two PRs:

| | PR 1 | PR 2 |
|---|---|---|
| Scope | **Publish** ZTS public keys from `sys.auth.zts` in ZMS | **Sign** with private keys that can change at runtime |
| Result | Publishing/retiring a public key is a ZMS-only operation | ZTS picks up a new private key without restart |
| Opt-in | `athenz.zts.jwk_source=sys_auth` | `athenz.zts.signing_ec_key_id` / `signing_rsa_key_id` (requires `sys_auth`) |

**Backward compatibility is a hard requirement for both PRs:** a deployment that does not
opt in must see no behavior change.

## 2. Key lifecycle

### 2.1 Key ids

Key ids are opaque; ZTS does not parse them. Requirements:

- Unique per algorithm and never reused for a different key.
- Distinct across the active algorithms (RSA, EC, later ML-DSA) in `sys_auth` mode (§4.4).
- Lowercase `[a-z0-9-]` recommended. Key ids are lowercased in ZTS caches
  (`DataStore.generateServiceKeyName`) and appear in role tokens (`k=`), JWT `kid` headers and
  ZPE key maps.

An earlier draft encoded the activation time in the key id and had each ZTS switch keys on its
own clock. It was replaced by explicit, config-driven activation (§5.3): rollback is a config
change, there is no dependence on host clocks or an id naming scheme, and the operator
controls exactly when signing moves to a new key.

### 2.2 Lifecycle

| Step | Who | When |
|---|---|---|
| 1. Add the new private key to the ZTS private key store | rotation process | any time |
| 2. Register its public key, same key id, in `sys.auth.zts` | rotation process | with step 1 |
| 3. Validators pick up the new public key | JWKS / SIA / ZPE | lead time (§2.3) |
| 4. Update the dynamic signing key id config to the new id | rotation process | ≥ step 2 + lead time |
| 5. Each ZTS verifies and switches (§5.3) | ZTS | next config check |
| 6. Remove the old public key from `sys.auth.zts` (and the old private key) | rotation process | ≥ step 5 on all hosts + longest validity of anything the old key signed (access/ID/role token max lifetime, signed policy expiry) + client cache TTL |

With daily rotation and multi-day token lifetimes, several keys are published at once.
Rollback before step 6: set the config back to the old key id.

### 2.3 Propagation lead times

- **JWKS consumers** (`/oauth2/keys`): ZTS domain refresh interval + relying-party JWKS cache.
  `JwtsSigningKeyResolver` in auth_core refetches at most once per 24h by default
  (`athenz.auth.millis_between_zts_calls`), so publish ≥ 24h + margin before activation.
- **ZPE consumers** (role tokens, signed policies): Java ZPE `FilePublicKeyStore` merges
  1. static `athenz.conf` `ztsPublicKeys` — loaded once at init, never reloaded;
  2. the SIA-written JWK file `/var/lib/sia/athenz.conf` — re-read on an unknown kid, at most
     every 30 minutes (`athenz.zpe.millis_between_reload_config`).

  Only source 2 sees rotated keys. Go SIA always requests `athenzJWK` on register/refresh
  (`libs/go/sia/agent/agent.go:356`) and ZTS fills it in `ZTSImpl.fillAthenzJWKConfig`.
  Lead time = ZTS domain refresh + SIA refresh interval + 30 minutes + margin.
- ZTS cannot verify that validators have fetched a key: a key being present in its
  `DataStore` only proves this ZTS instance synced it. Waiting out the lead time between
  steps 2 and 4 is the rotation process's responsibility.
- ZPE never removes keys from its map: a retired key stays trusted by a ZPE client until that
  process restarts. Retirement is not revocation.

## 3. Rotation compatibility matrix

For a deployment that opts in to rotation for everything ZTS signs:

| Signed artifact | Validator / key source | Rotation OK? |
|---|---|---|
| Access tokens, ID tokens | `/oauth2/keys` (`JwtsSigningKeyResolver`, external relying parties) | Yes, with PR 1 |
| ID tokens / JAG validated by ZTS itself | ZTS fetches its own `/oauth2/keys?rfc=true` (`ZTSImpl.java:504`) | Yes, with PR 1 (verify `JwtsHelper` refetch on unknown kid) |
| Role tokens, signed policies — Java ZPE | `FilePublicKeyStore`: SIA JWK file | Yes, with Go SIA |
| Signed policies — ZPU | `athenz.conf` + SIA JWK file + `updateZtsJwks` (`utils/zpe-updater/zpu_config.go:202`, `:214`) | Yes |
| Policy bundles | signed with current key; embedded JWKS; ETag covers the JWKS (`ZTSImpl.java:1981`) | Yes |
| ntokens ZTS → ZMS (`ZMSFileChangeLogStore`) | ZMS checks `sys.auth.zts` public keys | Only if the startup key stays published (§5.4) |
| Role tokens, signed policies — Node.js ZPE | static `athenz.conf` `ztsPublicKeys`, read once (`clients/nodejs/zpe/src/PublicKeyStore.js:20`) | **No** — needs JWK-file support |
| Custom `PublicKeyStore`, clients without SIA | static `athenz.conf` | **No** |
| `InstanceZTSProvider` register tokens | `JwtsSigningKeyResolver` on the provider JWKS URI (refetch on unknown kid, at most once per 24h) | Yes, with the §2.3 JWKS lead time |
| Domain data | signed by ZMS keys, checked against `athenz.conf` ZMS keys | Out of scope (ZMS key rotation) |
| X.509 certificates | cert signer, not the ZTS server key | Out of scope |

Deployments with clients in the **No** rows should rotate only the JWT signing key and keep
role tokens and policies on a stable key (see open question §7.3).

---

## 4. PR 1 — publish ZTS public keys from `sys.auth.zts` (implemented)

### 4.1 Before PR 1

| Item | Location |
|---|---|
| `ztsPublicKeys` read once from `athenz.conf`; startup fails if missing | `DataStore` constructor → `loadAthenzPublicKeys()` |
| `/oauth2/keys` → `dataStore.getZtsJWKList(rfc)` | `ZTSImpl.getJWKList` handler (`ZTSImpl.java:6867`) |
| `/athenzjwk` (consumed by SIA → ZPE) already built from `sys.auth.zts`, but refreshed only every `athenz.zts.jwk_update_interval_hours` (24h) | `ZTSImpl.validateAthenzJwkIsUpdated`, `updateAthenzJWK` |
| ZMS public keys verify signed domain data, including `sys.auth` itself | `DataStore.zmsPublicKeyCache` |

### 4.2 Property

```
athenz.zts.jwk_source=athenz_conf   # default — identical to previous behavior
athenz.zts.jwk_source=sys_auth
```

Constants: `ZTSConsts.ZTS_PROP_JWK_SOURCE`, `ZTS_JWK_SOURCE_ATHENZ_CONF`,
`ZTS_JWK_SOURCE_SYS_AUTH`. Any other value fails ZTS startup (`DataStore.isZtsJwkFromSysAuth(String)`
throws `IllegalArgumentException`). A `union` (athenz.conf ∪ sys.auth) mode was rejected:
keys in `athenz.conf` could never be retired. Documented in `servers/zts/conf/zts.properties`.

### 4.3 Behavior in `sys_auth` mode

- **Bootstrap.** `athenz.conf` `ztsPublicKeys` are still required and are what ZTS serves
  until the `sys.auth` domain is loaded. Once `sys.auth.zts` no longer lists a bootstrap key,
  it is no longer published (unless it is an active signing key, see guards).
- **Trigger.** `DataStore.addDomainToCache` calls `updateZtsJwkFromSysAuth(domainData, false)` when
  the domain is `sys.auth`. Startup loading (local and from ZMS) goes through the same method,
  so no separate rebuild after `init()` is needed.
- **No-op on unchanged keys.** The last applied `sys.auth.zts` key set (id → key) is kept; an
  identical set skips the rebuild unless `force` is set (§4.4).
- **Version.** Each successful rebuild increments `DataStore.getZtsJwkVersion()`.
- **Conversion.** `DataStore.buildJwkLists` (shared with ZMS JWK loading) converts each key to
  rfc and non-rfc JWKs via `getJWK`. Keys that can't be converted are skipped with a WARN
  naming the kid. `getJWK` supports RSA and EC only, and returns `null` for an EC key whose
  curve matches no named curve: such a JWK would have no `crv`, and Nimbus rejects the whole
  key set because of one invalid entry (ZMS accepts any key that parses). EC keys on named
  curves without an RFC name (e.g. `brainpoolP256r1`) are still published with that name.
- **Swap by reference.** `ztsJWKList` / `ztsJWKListStrictRFC` are `volatile` and replaced with
  new `JWKList` objects on each rebuild (also in `loadZtsJwk`); the shared instances are never
  mutated. Each request reads one list, so no paired-generation structure is needed.
- **`sys.auth` deleted** (`deleteDomainFromCache`): the lists are left as they are.
- **Logging.** INFO on change with the key ids added and removed (never key material).
- **`/athenzjwk`.** `ZTSImpl.isAthenzJwkUpdateRequired()` also returns true when
  `DataStore.getZtsJwkVersion()` differs from the version ZTSImpl last built from
  (`athenzJwkZtsVersion`), and `updateAthenzJWK` uses `dataStore.getZtsJWKList(TRUE)` for the
  zts section. SIA therefore gets new keys on its next refresh instead of up to 24h later.
  - The version is read once, **before** the keys are read, and that snapshot is acknowledged
    only after `/athenzjwk` is built successfully. A rebuild that lands mid-build triggers one
    more update instead of being lost.
  - If the build fails (`sys.auth.zms` missing or without valid keys, `getServiceIdentity`
    throws), the version stays pending and the build is retried at most once per
    `millisBetweenAthenzJWKRetries` (60s), so fixing only the ZMS keys still publishes the new
    ZTS keys without waiting for the 24h interval, and a failure doesn't make every request
    take `updateJWKMutex`.
  - In `sys_auth` mode the `sys.auth.zts` public-key list may be missing; the zts section comes
    from `DataStore`, which keeps the last valid keys.
  - In default mode the 24h interval logic and key source are unchanged.

### 4.4 Guards

1. **Never publish an empty list.** If the rebuild yields no valid JWKs (service missing, no
   keys, all unconvertible), the current lists are kept; ERROR log + metric
   `zts_jwk_rebuild_rejected`.
2. **Always publish the actual signing keys.** `ZTSImpl.getSigningPublicKeys()` derives the
   public key of each of `privateECKey`, `privateRSAKey`, `privateOrigKey` with
   `Crypto.extractPublicKey` and passes them (id + ybase64 PEM) to
   `DataStore.setZtsSigningPublicKeys` — before `dataStore.init()`, or after it for an injected
   `DataStore`. On each rebuild, `DataStore.mergeSigningPublicKeys` adds a signing key that is
   missing from `sys.auth.zts`, and replaces a `sys.auth.zts` entry that reuses the signing key
   id with a different key (compared as JWKs, `isSamePublicKey`). ERROR log + metric
   `zts_jwk_signing_key_mismatch` per affected key. This covers someone deleting the active
   key in ZMS, publishing a wrong key under its id, and a bootstrap key missing from
   `athenz.conf`.
   - Guard 1 is checked on the `sys.auth.zts` keys alone: signing keys never replace the
     lists by themselves.
   - `setZtsSigningPublicKeys` forces a rebuild from the cached `sys.auth` domain in `sys_auth`
     mode, so a later call (injected `DataStore`, or PR 2 after a key swap) takes effect
     immediately and drops a key ZTS no longer signs with.
   - In `sys_auth` mode the signing key ids must be distinct: `setZtsSigningPublicKeys` throws
     `IllegalArgumentException` (ZTS fails to start) on a duplicate. `FilePrivateKeyStore`
     defaults both the RSA and EC key ids to `0`, so set
     `athenz.auth.private_key_store.private_rsa_key_id` / `private_ec_key_id`. `sys.auth.zts`
     holds one key per id, and role tokens and ZPE look keys up by id only, so a shared id
     can't work with rotation. Default mode does not use the signing keys and is unaffected.
   - Key types `getJWK` can't convert (future ML-DSA) can't be published by this guard either.

### 4.5 Unchanged by PR 1

- ZMS public keys / ZMS JWK lists in `DataStore` (still `athenz.conf`; they verify `sys.auth`).
- `getPublicKey` / `svcPublicKeyCache` role-token and ntoken validation.
- Client-side `athenz.conf` consumers (`JwtsSigningKeyResolver`, ZPE).
- How ZTS loads and uses its private keys.

### 4.6 Tests

`DataStoreTest`: property parsing and invalid value; default mode ignores `sys.auth`;
add/remove keys (rfc and non-rfc); unchanged keys; service missing / no keys / no services /
only invalid keys; invalid key skipped; missing signing key published; signing key already
published not duplicated; signing key id reused with a different / invalid / null key; signing
keys set after load force a rebuild; duplicate signing key ids rejected (sys_auth only);
signing keys ignored in default mode and when
`sys.auth.zts` has no valid keys; other domains ignored; `sys.auth` delete; `jwkKeyIds`.
`ZTSImplTest`: `/athenzjwk` zts section follows the rebuilt list and refreshes before the 24h
interval; a failed build (no / missing `sys.auth.zms`) leaves the version pending, is throttled,
and is retried once ZMS keys are fixed; null `sys.auth.zts` key list; `getSigningPublicKey`
(valid, null id, unextractable key); default-mode behavior.

### 4.7 Verification before enabling `sys_auth` in an environment

1. `sys.auth.zts` public keys (`GET /zms/v1/domain/sys.auth/service/zts`) **must include**
   every key ZTS currently signs with.
2. Audit `sys.auth.zts` for stale or unexpected keys — all of them become published.
3. Capture `/oauth2/keys`, `/oauth2/keys?rfc=true` and `/athenzjwk` before the flip; after it
   they must match (or differ only by intended keys).
4. Smoke test: access token and ID token validated against the JWKS; one token-exchange or JAG
   flow (exercises ZTS self-validation).

---

## 5. PR 2 — runtime private key rotation (implemented)

### 5.1 Prerequisite: signing-use inventory

Confirm the matrix in §3 for the target deployment, in particular `InstanceZTSProvider` and
any non-Java ZPE clients. Recommended first cut: rotate only the JWT signing key
(`keyAlgoForJsonWebObjects`).

### 5.2 Where private keys are used today

Loaded once in `ZTSImpl.loadServicePrivateKey()` (`ZTSImpl.java:1140`) into
`privateECKey`, `privateRSAKey`, `privateOrigKey`, then copied into:

| Consumer | Location |
|---|---|
| `TokenIssuancePolicy.getServerPrivateKey` / `getSignPrivateKey` (tokens, policies, bundles) | `ZTSImpl.getServerPrivateKey`, `getSignPrivateKey` |
| `InstanceProviderManager` → `provider.setPrivateKey` once per provider | `ZTSImpl.java:422`, `InstanceProviderManager.java:194` |
| `ExternalPdpTokenProcessor` builder | `ZTSImpl.java:495` |
| Change log store (`ChangeLogStoreFactory.create(dir, PrivateKey, keyId)`) | `ZTSImpl.java:979` |
| OpenID discovery algorithm list | `ZTSImpl.java:626` |

About 65 upstream test references use the `protected` key fields directly.

### 5.3 Design

- **`KeyProvider`** that answers "current signing key(s)", used for every reference above.
  - Default implementation returns the static startup keys: no behavior change, no new
    threads.
  - Opt-in implementation is driven by **dynamic config** (`CONFIG_MANAGER`, same mechanism as
    `DynamicConfigLong` / `DynamicConfigBoolean` already used in `ZTSImpl`): one signing key id
    property per algorithm (EC, RSA, later ML-DSA; names TBD). Unset means "use the startup
    key", so the feature is off unless configured.
- **Activation flow.** Periodically (or on config change), for each algorithm whose configured
  key id differs from the current signing key id:
  1. Load that exact key from the private key store (see below). Missing → keep current key.
  2. Derive its public key (`Crypto.extractPublicKey`) and check that `sys.auth.zts` in the
     `DataStore` has an entry with **the same id and the same key** (JWK comparison, like
     `DataStore.isSamePublicKey`). An id match alone is not enough: a wrong key published under
     the right id would otherwise be activated.
  3. Check the new key ids are distinct across algorithms.
  4. Only then swap. On any failure: keep signing with the current key, ERROR log + metric,
     retry on the next check.
- **Private key store by id.** `PrivateKeyStore.getPrivateKey(service, host, region, algorithm)`
  has no key id parameter; the store decides which key it returns. Add a default method such as
  `getPrivateKey(service, host, region, algorithm, keyId)` (default returns `null`, so existing
  stores are unaffected) and implement it in the stores used for rotation.
- **Startup.** `loadServicePrivateKey()` runs before the `DataStore` has `sys.auth`, so the
  §5.3 check can't run yet. Start with the startup keys (as today), then run the activation
  check once after `dataStore.init()` before serving traffic. Open question §7.2 covers whether
  to instead trust the configured id at startup.
- Config reaching hosts at different times is fine: both keys are published during the overlap,
  and the §4.4 guard keeps publishing any key a host still signs with even if it was already
  removed from `sys.auth.zts`.
- Hold the current keys in one `AtomicReference` to an immutable {RSA, EC, orig} snapshot.
  Swap only on a complete, valid set (`PrivateKeyStore` implementations such as
  `NormalizingK8sSecretPrivateKeyStore` return `null` on errors).
- **Keep `DataStore` in sync:** on every swap call
  `dataStore.setZtsSigningPublicKeys(getSigningPublicKeys())` (validate distinct key ids before
  swapping — it throws on duplicates in `sys_auth` mode). It already forces a rebuild
  (§4.4), so a key ZTS stopped using is no longer published by the guard. The activation check
  above guarantees the new key is already in `sys.auth.zts`; the guard would otherwise publish
  it, but validators wouldn't have had the lead time to fetch it.
- Keep the old constructors and builder overloads; add accessors for the protected fields used
  by tests.
- **`InstanceZTSProvider.setPrivateKey`** (`InstanceZTSProvider.java:157-163`) writes `keyId`,
  `sigAlg` and `signer` non-atomically. Replace with an immutable holder and document that
  `setPrivateKey` may be called more than once.
- **OpenID discovery algorithms** must be computed from the currently loaded keys (needed for
  ML-DSA).
- **ML-DSA:** `DataStore.getJWK` needs `AKP` JWK support (draft-ietf-cose-dilithium), and the
  JWT libraries used by validators must support it. Until then ML-DSA public keys are skipped
  with a WARN and never published, and the §4.4 guard can't publish them either: ML-DSA needs
  JWK support before it can be a rotated signing key.

### 5.3.1 Implementation

- **Properties.** `athenz.zts.signing_ec_key_id`, `athenz.zts.signing_rsa_key_id`
  (`DynamicConfigString` on `CONFIG_MANAGER`; blank or unset = startup key) and
  `athenz.zts.signing_key_check_interval_secs` (static, default 60). Constants in `ZTSConsts`.
- **Opt-in.** The rotator is created only with `athenz.zts.jwk_source=sys_auth`; in default mode
  configured key ids are ignored with a WARN and no thread is started.
- **Classes** (package `com.yahoo.athenz.zts.signing`):
  - `ServerSigningKeys` — immutable {RSA, EC, orig} record; key selection delegates to
    `TokenIssuancePolicy`; also derives public keys (`publicKey`, moved from
    `ZTSImpl.getSigningPublicKey`) and the JWS algorithm list.
  - `SigningKeyRotator` — runs the §5.3 activation check. Each algorithm is resolved
    independently (one failing doesn't block the other); the new set is rejected if the EC and
    RSA ids collide. A key loaded from the store is cached by id until it is activated, so a key
    waiting for publication is not re-fetched on every check. Checks run on one daemon thread
    (`scheduleWithFixedDelay`); exceptions are logged and the next check still runs.
  - Metrics: `zts_signing_key_activated`, `zts_signing_key_activation_failed`,
    `zts_signing_key_check_failed`.
- **Only startup algorithms rotate.** A key id configured for an algorithm with no startup key, or
  whose startup key has no id, is an activation failure; the orig (algorithm-less) key is never
  rotated.
- **Activation is all-or-nothing.** `ZTSImpl.activateSigningKeys` first hands the new key to the
  instance provider manager (the only consumer that can reject it), then updates the `DataStore`
  and `signingKeys`. The rotator records the new keys as active only after the listener
  returns; if it throws, the failure is logged and counted and the same switch is retried on the
  next check. `InstanceProviderManager.setServerPrivateKey` stores the key only after every
  cached `sys.auth.zts` provider accepted it (providers already updated get the previous key
  back if a later one rejects it), and matches that provider by exact name.
- **Discovery metadata.** The OpenID and OAuth metadata objects are never modified once
  published: `setupMetaConfigObjects` builds new ones (signing and DPoP algorithms) and swaps
  the `volatile` references, on rotation and when DPoP is enabled at startup.
- **Retired startup key.** After the startup check, `SigningKeyRotator.verifyStartupKeys` makes
  ZTS fail to start (`IllegalStateException`) if, for an algorithm with a startup key, a key id
  is configured, ZTS is still signing with the startup key (the configured key was not
  activated, e.g. key store outage, or the configured id is the startup key's own id) and the
  startup key is not published in `sys.auth.zts` with the same key. A replacement key that was
  activated already passed the same check. Otherwise the §4.4 guard would put a retired, possibly
  compromised, key back in that host's JWKS. With no key id configured the startup key is used
  as before. Trade-off: a pod restarting during a key store or ZMS outage crash-loops instead of
  serving; running pods are not affected.
- **Check failures.** The periodic check catches `Throwable` (anything escaping would stop the
  scheduler) and increments `zts_signing_key_check_failed`; alert on it and on
  `zts_signing_key_activation_failed`.
- **Concurrency.** The rotator reads each key id under its `DynamicConfigString`'s monitor, which
  `DynamicConfig` holds when it writes its non-volatile value on a reload.
  `DataStore.setZtsSigningPublicKeys` reads the cached `sys.auth` domain and rebuilds while
  holding `ztsJwkMutex`; `addDomainToCache` stores a new domain before rebuilding under that lock,
  so a rotation can't reapply an older domain over a newer one.
- **Unusable candidates.** A key whose public key can't be extracted is dropped from the
  rotator's cache, so a key repaired in the store under the same id is reloaded next check.
- **Check interval.** A missing, non-numeric or non-positive
  `athenz.zts.signing_key_check_interval_secs` falls back to 60 seconds with a WARN.
- **Intentionally not handled by ZTS:**
  - After a switch the previous key is no longer an always-published signing key (§4.4 guard).
    Keeping it in `sys.auth.zts` for the longest token lifetime is the rotation process's job
    (§2.2 step 6); pinning it in ZTS would also block a deliberate retirement.
  - The change log store keeps the startup key (§5.4); it is the only consumer that captures a
    key at startup.
- **Revert.** Unsetting a key id, or setting it to the startup id, switches back to the startup
  key (kept in memory) — this also requires the startup key to still be published.
- **Store lookup.** `PrivateKeyStore.getPrivateKey(service, host, region, algorithm, keyId)`
  default method returns `null`. The rotator rejects a key whose id differs from the requested
  one or whose algorithm doesn't match the slot. No in-repo store implements it yet; the store
  used for rotation must.
- **`ZTSImpl`.** The `privateECKey`/`privateRSAKey`/`privateOrigKey` fields are replaced by one
  `volatile ServerSigningKeys signingKeys`. `loadSigningKeyRotator()` runs right after the
  `DataStore` is initialized (or injected) and does one synchronous check before any key
  consumer is created; `startSigningKeyRotator()` starts the periodic check at the end of the
  constructor. On each switch `activateSigningKeys` updates `signingKeys`, calls
  `dataStore.setZtsSigningPublicKeys`, gives the new instance-provider key to
  `InstanceProviderManager.setServerPrivateKey`, and recomputes the OpenID/OAuth signing
  algorithm lists.
- **`ExternalPdpTokenProcessor`** reads keys through a `Supplier<ServerSigningKeys>`.
- **`InstanceProviderManager.setServerPrivateKey`** updates cached `sys.auth.zts` class providers;
  a provider being created concurrently is re-keyed before it is cached.
- **`InstanceZTSProvider`** holds key id, algorithm and signer in one immutable `SigningKey`
  swapped atomically; a failed `setPrivateKey` leaves the previous key in place.
- **`DataStore.isZtsPublicKeyPublished`** checks the cached `sys.auth.zts` keys only (not the JWK
  lists, which also contain the merged signing keys).

### 5.4 Change log store

- `ZMSFileChangeLogStore` signs 24h ntokens to ZMS with the key passed at startup
  (`ZMSFileChangeLogStore.java:130`). Do not hot-swap it. Documented rule: with the ZMS change
  log store, the startup key must stay in `sys.auth.zts` while ZTS runs on it (or restart ZTS
  on the rotation cadence). If the key is retired, ZMS rejects the sync and ZTS stops getting
  domain updates — including the `sys.auth` updates PR 1 depends on.
- `S3ChangeLogStoreFactory` (`libs/java/server_aws_common`, package
  `io.athenz.server.aws.common.store.impl`) ignores the `privateKey`/`privateKeyId` arguments
  of `create()` and returns `new S3ChangeLogStore(rootDirectory)`. `S3ChangeLogStore.getS3Client()`
  builds the client with the AWS SDK default credentials provider chain (the ZTS host's IAM
  role), so the signing key is not involved and rotation cannot break sync.
- Typical from-scratch flow: bootstrap with a static `athenz.conf` key and the ZMS change log
  store, then switch to S3 and enable rotation.

### 5.5 Activation contract

ZTS switches to a key only when (a) the dynamic config names it, (b) the private key store
returns it by that id, and (c) `sys.auth.zts` publishes the same public key under that id. The
rotation process must not update the config until at least the lead time in §2.3 after
publishing the public key.

---

## 6. Out of scope

- ZMS signing key rotation (domain data).
- X.509 certificate signer keys.
- Node.js ZPE JWK-file support (separate upstream PR).

## 7. Open questions

1. Should the PR 1 rebuild also run on a timer? Domain updates are probably enough since
   `sys.auth` changes propagate via the normal sync.
2. ~~PR 2: property names, check interval, startup behavior~~ — resolved in §5.3.1: start with
   the startup keys and switch after `init()`.
3. Should role-token/policy signing get its own key setting so JWT-only rotation is explicit in
   config?
