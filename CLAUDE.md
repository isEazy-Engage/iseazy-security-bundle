# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**iseazy/security** is a Symfony 7.4 bundle providing authentication and authorization for IsEazy microservices. Current version: 4.0.1 (Symfony 7.4). Symfony 6.4 consumers use 2.x

**Stack:** PHP 8.5+, Symfony 7.4, PHPUnit 11.5, PSR-12

**Two Main Features:**
1. **Authentication** (`Security\` namespace): JWT (Keycloak) + API Key authenticators
2. **Authorization** (`Authorization\` namespace): Capability-based access control with hexagonal architecture

## Development Commands

```bash
# Code style check (PSR-12)
composer cs

# Code style auto-fix
composer cbf

# Syntax check
php -l src/path/to/file.php

# CI (.github/workflows/ci.yml): validate, tests, cs and audit on PHP 8.5, lowest and highest deps

# Run tests (when PHPUnit is configured)
vendor/bin/phpunit
vendor/bin/phpunit tests/Authorization/Domain/Model/CapabilityTest.php  # Single test
```

## Architecture

### Security Module (Authentication)

**Location:** `src/Security/`

Simple authenticators for Symfony Security:
- `JwtAuthenticator`: Validates JWT from Keycloak, uses `JwtUserFactoryInterface` to create users
- `ApiKeyAuthenticator`: Validates API Keys, uses `ApiKeyUserFactoryInterface` to create users

**User Factory Pattern:** Consumer applications must implement `JwtUserFactoryInterface` or `ApiKeyUserFactoryInterface` to create their domain users from auth tokens.

### Authorization Module (v2.0+)

**Location:** `src/Authorization/`

**Hexagonal Architecture (Ports & Adapters):**

```
Authorization/
├── Domain/           # Core business logic, no framework dependencies
│   ├── Model/        # Capability, Capabilities, Scope (value objects)
│   ├── Service/      # Ports (interfaces): CapabilityProvider, AuthorizationUser
│   └── Exception/    # Domain exceptions
├── Infrastructure/   # Driven adapters (outbound)
│   ├── HttpCapabilityProvider.php    # Fetches capabilities from Platform API
│   └── CachedCapabilityProvider.php  # PSR-6 cache decorator
├── UI/               # Driving adapters (inbound)
│   └── Voter/        # CapabilityVoter (Symfony Security integration), PlatformSubject (its subject)
└── Application/      # CapabilityAuthorizer (generic capability decision, used by the voter and consumers)
```

**Key Concepts:**
- **Port:** Interface in `Domain/Service/` (e.g., `CapabilityProvider`)
- **Driving Adapter:** Entry point (UI layer) - `CapabilityVoter`
- **Driven Adapter:** Exit point (Infrastructure layer) - `HttpCapabilityProvider`, `CachedCapabilityProvider`

**Flow:**
1. Controller calls `$this->denyAccessUnlessGranted('capability:view_business@platform:{platformId}')`
   (or a `global`/`business`/`hierarchy` attribute with a `PlatformSubject` as subject)
2. Symfony Security invokes `CapabilityVoter` (UI/Driving Adapter). `InternalServiceUser` is granted
3. Voter picks the **explicit platform**: with `platform` scope each context is its own platform;
   otherwise the `PlatformSubject`, which must be the platform the contexts belong to
   (without it → deny; the token platform is never used). Contexts must be single ids
   (`CapabilityAttribute::of()` builds attributes from request values safely)
4. Voter calls `CapabilityAuthorizer::isGranted()` (Application), which calls
   `CapabilityProvider->capabilities($userId, $platformId)` (Port, no roles)
5. The provider resolves the user's roles **in that platform** and returns `Capabilities::noAccess()` without access (`empty()` = access, no capabilities)
   (`HttpCapabilityProvider` → Platform API; Platform → its database)
6. `Capability::matches()` decides; any error or no provider → deny (fail-closed)

The voter is always active (no `voter_enabled` option since 4.0) and never reads the token roles.

### Critical Architecture Decision: Service-to-Service Authentication

**IMPORTANT:** `HttpCapabilityProvider` uses **API Key authentication**, NOT JWT propagation.

**Why:**
- Background jobs, CLI commands, and workers have no user context
- Service-to-service auth should use service credentials, not user tokens
- Simplifies communication between microservices

**Implementation:**
- Header: `X-API-Key: {key}`
- Endpoint: `GET /internal/api/v1/users/{userId}/capabilities?platformUid={platformId}`
- Config: `PLATFORM_SERVICE_API_KEY` environment variable

**Implications:**
- Platform microservice must provide `/internal/api/v1/users/{userId}/capabilities` endpoint
- Consumer microservices (Task, Supervisor) configure `PLATFORM_SERVICE_API_KEY`
- No `JwtProvider` needed (was removed in refactoring)

See `NOTES_ARCHITECTURE.md` for full architectural decision record.

## Code Conventions

**Follow PSR-12:** Run `composer cs` before committing.

**Authorization Module Conventions:**
- Use `declare(strict_types=1)` in all PHP files
- Prefer `readonly` classes where possible
- Use constructor property promotion
- Domain models are immutable value objects
- Ports (interfaces) go in `Domain/Service/`, not a separate `Contract/` folder
- Adapters implement or use ports, never both
- Named parameters in tests for clarity

**Namespace Rules:**
- `Security\`: Authentication (JWT, API Key)
- `Authorization\Domain\`: Core models, ports, domain services
- `Authorization\Infrastructure\`: Driven adapters (HTTP clients, cache, repositories)
- `Authorization\UI\`: Driving adapters (Voters, Controllers)
- `Authorization\Application\`: Application services (`CapabilityAuthorizer`)

## Testing

**Test Structure:**
- `tests/` mirrors `src/` structure
- Use PHPUnit attributes: `#[Test]`, not docblock annotations
- Mock dependencies, test behavior
- Named parameters for test clarity: `new HttpCapabilityProvider(platformUrl: '...', serviceApiKey: '...')`

**Example Test Pattern:**
```php
#[Test]
public function testDescriptiveName(): void
{
    // ARRANGE
    $mock = $this->createMock(Dependency::class);
    $sut = new SystemUnderTest(dependency: $mock);
    
    // ACT
    $result = $sut->method();
    
    // ASSERT
    $this->assertSame($expected, $result);
}
```

## Configuration

**Bundle Configuration:** `src/DependencyInjection/Configuration.php`

**Auto-registered Services:**
- `config/services.yaml` registers `CapabilityFilter`; `IseazySecurityExtension` registers `CapabilityAuthorizer` and `CapabilityVoter` (always)
- `authorization.http` → the bundle registers `HttpCapabilityProvider`; otherwise the app aliases its own `CapabilityProvider` (Platform)
- `authorization.cache` decorates whichever `CapabilityProvider` is used (`iseazy_security.cached_capability_provider`), on the microservice's `cache.app` by default
- `CapabilityCacheInvalidator` (port, `Domain/Service`): `CachedCapabilityProvider`, or `NullCapabilityCacheInvalidator` without cache
- `DependencyInjection/Compiler/CapabilityProviderPass`: with `authorization` enabled, exactly one provider or the container does not compile
- Sections are enabled by writing them (`canBeEnabled()`); no `GlobalAuthorizationListener`: consumers need an `access_control` rule for the API

**Environment Variables:**
- Authentication: `IDAM_URI`, `IDAM_EXPECTED_ISSUER_URI`, `IDAM_AUDIENCE` (realm name), `API_KEY`, `API_KEY_ALTERNATIVE` (optional, key rotation)
- JWT accepts access tokens (`typ: Bearer`) of any client of the realm (one Keycloak client per brand)
- Authorization (`authorization.http` defaults): `PLATFORM_URL`, `PLATFORM_SERVICE_API_KEY`

## Two Usage Scenarios

**Producer (Platform):** Has database with capabilities. Implements `CapabilityProvider` using database queries. Provides HTTP API for consumers.

**Consumer (Task/Supervisor):** No capability database. Enables `authorization.http` so the bundle uses `HttpCapabilityProvider` to fetch from Platform (cached by the bundle).

See `README.md` sections "Scenario 1" and "Scenario 2" for detailed setup.

## Common Patterns

**Fail-Closed Security:** All errors in `HttpCapabilityProvider` throw `CapabilityProviderUnavailableException`, and any error denies (there is no fail-open option).

**Decorator Pattern:** `CachedCapabilityProvider` decorates any `CapabilityProvider` with PSR-6 caching. No changes to decorated provider needed.

**Port-Adapter:** Always depend on ports (interfaces in `Domain/Service/`), never on concrete adapters. Symfony DI resolves implementations.

## File Naming

- Domain models: `Capability.php`, `Scope.php` (singular, noun)
- Collections: `Capabilities.php` (plural)
- Services: `CapabilityFilter.php`, `CapabilityProvider.php` (noun)
- Adapters: `HttpCapabilityProvider.php`, `CachedCapabilityProvider.php` (adjective + noun)
- Voters: `CapabilityVoter.php`
- Tests: `{ClassName}Test.php`

## Version Notes

**v4.0.1 (current):**
- `Capabilities::noAccess()` / `hasPlatformAccess()`: the provider returns `noAccess()` without access; `HttpCapabilityProvider` requires `hasAccess`

**v4.0.0:**
- `CapabilityAuthorizer` (Application) and `PlatformSubject`; the voter decides on the explicit platform
- `CapabilityProvider::capabilities(userId, platformId)` without roles; provider returns empty without access (`noAccess()` since 4.0.1)
- `voter_enabled` removed; fail-closed without provider (`InternalServiceUser` still granted)
- JWT only accepts access tokens (`typ: Bearer`); API Key constant-time and never empty;
  `HttpCapabilityProvider` never follows redirects; no token-platform fallback; hashed cache keys
- Simplified configuration (`authorization.http`, cache for any provider, boot-time checks); removed
  `GlobalAuthorizationListener`, `fail_mode` and the `platformId()` of the user interfaces

**v3.0.0:**
- Requires Symfony 7.4

**v2.0.0:**
- Added Authorization module with capability-based access control
- Hexagonal architecture for Authorization
- Backward compatible with v1.x (Security module unchanged)
- Service-to-service authentication uses API Key (architectural decision)

**v1.x:**
- JWT and API Key authentication only
- No authorization features
