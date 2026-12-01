# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [4.0.1] - 2026-12-01

A provider tells "no access to the platform" apart from "access but no capabilities", so a
consumer can check that the user belongs to a platform through its `CapabilityProvider`.

### Added
- `Capabilities::noAccess()` and `Capabilities::hasPlatformAccess()`. `Capabilities::empty()` keeps
  meaning "access but no capabilities". `add()`, `merge()`, `filterByActions()` and
  `CapabilityFilter` keep the access state; a collection without access cannot hold capabilities
  (`InvalidCapabilityException('capabilities_without_platform_access')`).

### Changed
- The `CapabilityProvider` contract: return `Capabilities::noAccess()` when the user has no access
  to `$platformId` (before: `Capabilities::empty()`).
- `HttpCapabilityProvider` requires a boolean `hasAccess` in the response of
  `/internal/api/v1/users/{userId}/capabilities` (`false` → `Capabilities::noAccess()`); without it
  the response is malformed (`http_capability_provider_malformed_response`, deny).
- `CachedCapabilityProvider` stores `{hasPlatformAccess, capabilities}`; entries in another format
  (the former bare list) are discarded and recalculated.

### Upgrade from 4.0.0
1. Platform: return `Capabilities::noAccess()` from its provider when the user has no access to
   the platform, and `hasAccess` in `/internal/api/v1/users/{userId}/capabilities`.
2. Deploy Platform before the consumers: with 4.0.1, a Platform without `hasAccess` makes every
   capability check of the consumers deny.

## [4.0.0] - 2026-12-01

Capability decisions are taken on the **explicit platform** of each check (the one the
microservice resolves from the request), with the user's roles **in that platform**, never the
roles or the platform of the token. The bundle configuration is simplified: the only difference
between microservices is where the capabilities come from (Platform's own provider, or HTTP).
Major version: it changes the configuration, the `CapabilityProvider` port and the user interfaces.

### Added
- `Authorization\UI\Voter\CapabilityAttribute::of($action, $scope, ...$contextIds)`: builds a voter
  attribute and rejects any context that is not a single id. Use it whenever a context comes from
  the request: the voter grants when ANY context matches, so a raw `victim,mine` value concatenated
  into the attribute would be granted by `mine`.
- `iseazy_security.authorization.http`: the bundle registers `HttpCapabilityProvider` itself
  (URL and key default to `%env(PLATFORM_URL)%` and `%env(PLATFORM_SERVICE_API_KEY)%`). Consumers
  no longer declare the provider, the cache decorator or the alias in `services.yaml`.
- `iseazy_security.authorization.cache` is applied to **any** `CapabilityProvider` (also the one of
  Platform), with the new option `cache.pool` (default `cache.app`).
- `Authorization\Domain\Service\CapabilityCacheInvalidator::invalidate($userId, $platformId)`:
  drops the cached capabilities of a user in a platform (implemented by `CachedCapabilityProvider`;
  a no-op `NullCapabilityCacheInvalidator` when the cache is disabled). A failure is logged as
  `capability_cache_invalidation_failed`. With it, the capability cache (store and invalidation)
  lives only in the bundle; its backend is the `cache.app` of each microservice.
- Boot-time checks (`CapabilityProviderPass`): with `authorization` enabled the container does not
  compile without a `CapabilityProvider`, with `http` and an application provider at once, or with
  a provider that does not implement the port. Before, a missing provider denied every check.
- `Authorization\Application\CapabilityAuthorizer`: application service with the generic decision
  `isGranted(userId, platformId, action, scope, contextIds)`. Fail-closed, never throws. Registered
  by the bundle and autowirable by type, for consumers that need the decision outside the voter.
- `Authorization\UI\Voter\PlatformSubject`: subject to pass to `isGranted()` /
  `denyAccessUnlessGranted()` with the platform of a `global`, `business` or `hierarchy` check. It
  must be the platform the checked contexts belong to (for a business or hierarchy, the platform of
  that record): wildcard capabilities of that platform match any context.

### Changed
- **BREAKING:** requires PHP `>=8.5` (all the consumers already run on 8.5); `config.platform.php`
  is `8.5.0`, so the lock resolves for it.
- **BREAKING (configuration):** every section is enabled by writing it (`jwt: { user_class: ... }`,
  `authorization: ~`); `enabled: true` is still accepted. `jwt.user_class` and
  `api_key.user_class` are required when their section is enabled.
- `CapabilityVoter` delegates the decision to `CapabilityAuthorizer` and uses the explicit platform:
  with `platform` scope, each context of the attribute is its own platform
  (`capability:x@platform:B` is decided in B, whatever the platform of the JWT); with `global`,
  `business`, `hierarchy` (or `platform` with a `*` context), the `PlatformSubject` platform.
- The voter no longer reads the token roles.
- Log names: errors of the `CapabilityProvider` are logged by `CapabilityAuthorizer` as
  `capability_authorizer_provider_unavailable` / `capability_authorizer_unexpected_error` (before
  `capability_voter_provider_unavailable` / `capability_voter_unexpected_error`), with `user_id`,
  `platform_id`, `action`, `scope` and `context_ids` instead of `attribute`. Review alerts that
  filter by the old names. The voter keeps `capability_voter_unexpected_error` only for its own
  unexpected errors, and adds `capability_voter_no_platform` (error, check without platform → deny).
- `CapabilityAuthorizer` treats an empty user, or a platform that is empty, `*`, a comma-separated
  list or padded with spaces, as an invalid request (deny); `PlatformSubject` rejects the same
  platform values: the provider only ever receives a single platform id.
- With `platform` scope and several contexts, the voter asks the provider once per platform.

### Removed
- **BREAKING:** `GlobalAuthorizationListener`. Authentication of the API routes is the job of the
  `access_control` rule of the firewall (`{ path: ^/api, roles: IS_AUTHENTICATED }`), which every
  microservice must have. The listener was only reached without that rule, answered 403 instead of
  401, overrode `PUBLIC_ACCESS` exceptions, required a user on routes outside every firewall and
  validated `platformId`/`platformUid` query parameters (resolving the platform is not the job of
  the bundle).
- **BREAKING:** `AuthorizationUser::platformId()` and `ApiKeyUserFactoryInterface::platformId()`;
  `ApiKeyUserFactoryInterface::createFromApiKey(string $apiKey)` no longer receives a platform, and
  `ApiKeyAuthenticator` no longer reads `platformId`/`platformUid` from the query. The bundle never
  uses the platform of the user: each check receives an explicit platform.
- **BREAKING:** configuration options `authorization.platform_url` and
  `authorization.service_api_key` (now `authorization.http.platform_url` / `.service_api_key`) and
  `authorization.http.fail_mode`, with the `$failClosed` argument of `HttpCapabilityProvider`.
  `fail_mode: open` was documented as "allow" but returned no capabilities (deny): errors always
  deny.
- `config/authorization.yaml` (it registered nothing).
- **BREAKING:** the fallback to the platform of the token. A `global`, `business` or `hierarchy`
  check (or `platform` with a `*` context) without a `PlatformSubject` is **denied** and logged as
  `capability_voter_no_platform`. With the platform of the token, a wildcard capability the user
  holds there granted the contexts of any other platform.
- **BREAKING:** configuration option `iseazy_security.authorization.voter_enabled`. A configuration
  that still sets it fails with `Unrecognized option "voter_enabled"`. The voter is always active.
- **BREAKING:** `$roles` parameter of `CapabilityProvider::capabilities()`: the signature is now
  `capabilities(string $userId, string $platformId): Capabilities` (also in `HttpCapabilityProvider`
  and `CachedCapabilityProvider`).
- **BREAKING:** `CapabilityVoter` constructor is now `(CapabilityAuthorizer $authorizer,
  LoggerInterface $logger)`. The voter is `@internal`: it is registered by the bundle.

### Security
- `JwtAuthenticator` only accepts **access tokens** (`typ` must be `Bearer`): before, an ID token
  or a refresh token of the realm, signed with the same key, was accepted too. Every client of the
  realm is still accepted (one Keycloak client per brand); nothing changes in Keycloak.
- `JwtAuthenticator` hardening:
  - Rejects tokens without `exp` (php-jwt only checks it when present).
  - Only signature keys of the JWKS (`use: sig`) validate tokens.
  - The JWKS cache key is namespaced by `IDAM_URI` and realm (`iseazy_security.jwks.{sha256}`, before
    `jwks_cache`): environments or realms sharing a cache pool no longer read each other's keys.
  - On an unknown `kid` (a key just rotated in Keycloak) the JWKS is downloaded again, at most once
    every 30 seconds (before: 401 until the 5-minute cache expired).
  - **BREAKING:** `IDAM_URI` must be `https` unless `kernel.debug`: otherwise every token is
    rejected and `IDAM_URI is not https` is logged. New option `jwt.require_https` (`null` by
    default; `false` on a private network) and constructor argument `$allowInsecureIdamUri`.
- Security logs record the path (`getPathInfo()`) instead of the URI with its query string, and
  `HttpCapabilityProvider` logs the length of an invalid response instead of its first 200 bytes.
- `firebase/php-jwt` is required as `^7.0.5` (it was pinned to `v7.0.5`, so microservices could not
  get its security fixes); `psr/cache` and `psr/log` as `^3.0`.
- CI workflow (`.github/workflows/ci.yml`): `composer validate`, tests, PSR-12 and `composer audit`
  on every pull request, with the lowest and the highest dependencies allowed on PHP 8.5. Actions
  pinned by commit SHA, read-only token.
- Optional `API_KEY_ALTERNATIVE`: a second key accepted by `ApiKeyAuthenticator`, to rotate the
  shared key microservice by microservice without a coordinated deploy (see the README). Ignored
  when not defined; both comparisons always run in constant time.
- `ApiKeyAuthenticator` compares the key in constant time (`hash_equals`) and rejects every
  request when `API_KEY` is empty (before, an empty `X-API-Key` header matched an empty `API_KEY`
  and authenticated an `InternalServiceUser`, which bypasses every capability check).
- `HttpCapabilityProvider` never follows redirects (`max_redirects: 0`): Symfony HttpClient keeps
  custom headers on a redirect to another host, so `X-API-Key` would have been sent there. A 3xx or
  any status other than 200/4xx/5xx makes the provider unavailable (no retry), logged as
  `http_capability_provider_redirect_refused` / `http_capability_provider_unexpected_status`.
- `CapabilityVoter` rejects (as malformed, deny) any context that is not a single id
  (`[A-Za-z0-9._-]+`) or `*`, and a trailing newline in the attribute.
- `CachedCapabilityProvider` keys are `{prefix}__{sha256 of the platform and user}`: the sanitized
  keys let two different (platform, user) pairs share an entry (e.g. `a:b` and `a_b`). Existing
  entries are not read any more (one cache miss per user and platform after the upgrade).
- Requires Symfony `^7.4.24` for `security-http`, `security-core`, `http-kernel` and `http-client`
  (CVE-2026-134790, CVE-2026-133753, CVE-2026-133743, CVE-2026-133750, CVE-2026-133757,
  CVE-2026-133758, CVE-2026-134792).
- Without `authorization`, `capability:` attributes are **denied** (before: granted).
  `InternalServiceUser` is still granted.
- The `CapabilityProvider` contract requires the roles of the user in the requested platform and
  an empty set when the user has no access to it: the platform may come from the client.

### Upgrade from 3.x
0. Check that `IDAM_URI` is `https` in production, or set `jwt.require_https: false` if it is an
   internal http URL on a private network: otherwise every login fails after the upgrade.
1. `config/packages/iseazy_security.yaml`:
   ```yaml
   iseazy_security:
       jwt:     { user_class: App\Security\User }
       api_key: { user_class: App\Security\ApiKeyUser }
       authorization:
           http: ~   # consumers; Platform: `authorization: ~`
   ```
   Remove `voter_enabled`, `fail_mode` and the top-level `platform_url` / `service_api_key` (now
   under `http`, by default from `PLATFORM_URL` / `PLATFORM_SERVICE_API_KEY`). Remove the
   `authorization` section if the microservice makes no capability checks.
2. Consumers: remove the `HttpCapabilityProvider`, `CachedCapabilityProvider` and
   `CapabilityProvider` definitions from `services.yaml`. Platform: keep the alias of its provider
   (or use `#[AsAlias(CapabilityProvider::class)]`), remove its own capability cache and call
   `CapabilityCacheInvalidator::invalidate()` where it invalidated it.
3. `config/packages/security.yaml`: keep a rule that requires an authenticated user for the API
   (`- { path: ^/api, roles: IS_AUTHENTICATED }` or `ROLE_USER`).
4. User classes: remove `platformId()` from the classes that only had it for the bundle, and drop
   the `$platformId` parameter of `createFromApiKey()`.
5. Own `CapabilityProvider` implementations: drop the `$roles` parameter, resolve the user's roles
   in `$platformId` and return `Capabilities::empty()` when the user has no access to it.
6. `capability:x@platform:{id}` attributes: pass the platform of the request or of the record,
   never the platform of the token. For the other scopes pass a `PlatformSubject` with the platform
   the business or hierarchy belongs to: without it the check is now denied. Build attributes that
   contain request values with `CapabilityAttribute::of()`.

## [3.0.0] - 2026-11-17

### Changed
- **BREAKING:** requires Symfony `^7.4` (Symfony 6.4 is no longer supported). Consumers still on
  Symfony 6.4 must stay on `iseazy/security: ^2.0` (maintained in the `2.x` branch).
- Symfony dependencies use `^7.4` constraints instead of exact pinned versions.
- `symfony/http-kernel` and `symfony/security-core` are now declared explicitly (they were used
  but only pulled in transitively).
- `IseazySecurityExtension` extends `Symfony\Component\DependencyInjection\Extension\Extension`
  (the HttpKernel `Extension` is internal since Symfony 7.1).
- `CapabilityVoter::voteOnAttribute()` accepts the optional `?Vote $vote` argument introduced in
  Symfony 7.3 (forward compatible with Symfony 8).
- Dev: `squizlabs/php_codesniffer` constraint relaxed to `^4.0` (4.0.1 is blocked by a security advisory).

### Fixed
- `GlobalAuthorizationListener` validates `platformId` / `platformUid` with `Uuid::isValid()` (canonical
  RFC 4122 format). `Uuid::fromString()` accepted any 16-character string as a binary UUID, so values
  like `not-a-valid-uuid` were not rejected with `400 invalid_uuid`.
- Docs and config info now state the real header sent by `HttpCapabilityProvider`: `X-API-Key`
  (changed in 2.0.0 but still documented as `X-Service-API-Key`).
- Tests: fixed outdated `HttpCapabilityProvider` tests (expected header name, retry-after-timeout
  test using a bare `MockResponse`, mocking the final `Exception::getMessage()`).

## [2.0.1] - 2026-09-30

### Fixed
- `CapabilityFilter` now applies the documented "least restrictive capability wins" rule with the
  real context model: a PLATFORM capability (context: the platform id) absorbs the BUSINESS and
  HIERARCHY capabilities (context: business / hierarchy node ids) of the same action. Before, it
  compared contexts id by id, and a business id is never inside a platform id, so only GLOBAL (`*`)
  absorbed anything.
- The rule is now driven by `Scope` (restriction level and `Scope::covers()`): a new scope only has
  to be declared there to be absorbed by the scopes that cover it. BUSINESS and HIERARCHY still do
  not absorb each other.

### Changed
- `CapabilityFilterInterface::filterRestrictive()` documents its precondition: the collection must
  contain the capabilities of a single platform, because contexts are no longer compared.
- `composer.json` no longer declares `version`: the version comes from the git tag. A hardcoded
  version that does not match the tag makes Packagist skip the tag.

## [2.0.0] - 2026-05-29

### Added
- New namespace `Iseazy\Security\Authorization\` for capability-based authorization system
- Domain models: `Capability`, `Capabilities` collection, `Scope` value object
- Domain service interfaces (ports): `CapabilityProvider`, `JwtProvider`, `AuthorizationUser`
- Domain service: `CapabilityFilter` for filtering restrictive capabilities
- UI Voter: `CapabilityVoter` for Symfony Security integration
- Infrastructure adapters: `HttpCapabilityProvider` for fetching capabilities from remote HTTP API
- Infrastructure decorator: `CachedCapabilityProvider` for caching capability lookups
- Configuration tree `iseazy_security.authorization.*` with http and cache settings
- Domain exceptions: `InvalidCapabilityException`, `CapabilityProviderUnavailableException`

### Changed
- Minimum PHP version requirement raised to 8.3
- Extension now uses `Configuration` class for proper configuration tree processing
- JWT authenticator configuration now optional (only registered if `jwt_user_class` is configured)

### Fixed
- N/A

### Migration Guide from v1.x to v2.0

**Backward Compatibility:** v2.0 is fully backward-compatible with v1.x. The existing `Security\` namespace remains unchanged. The new `Authorization\` namespace is additive only.

**No Breaking Changes:** If you're using v1.x for JWT/API Key authentication, you can upgrade to v2.0 without any code changes. The authorization system is optional.

**To Use New Authorization Features:**
1. Upgrade to `iseazy/security:^2.0`
2. Implement a `CapabilityProvider` in your microservice (see README.md for examples)
3. Register the provider in your `services.yaml`
4. Use `CapabilityVoter` in your security checks (see README.md)

See README.md → Authorization section for detailed migration examples.

---

## [1.0.3] - 2026-05-28

### Changed
- Updated Symfony dependencies to 6.4.*
- Updated cache component version

---

## [1.0.2] - Earlier

### Added
- JWT authentication with Keycloak integration
- API Key authentication support
- User factory interfaces for custom user loading

---

[2.0.0]: https://github.com/iseazy/security/compare/v1.0.3...v2.0.0
[1.0.3]: https://github.com/iseazy/security/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/iseazy/security/releases/tag/v1.0.2
