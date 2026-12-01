# Iseazy Security Bundle

Este paquete proporciona autenticadores para Symfony que permiten validar JWT emitidos por Keycloak y autenticación por API Key.

---

## Instalación

1. Añade el paquete a tu proyecto Symfony con Composer:

```bash
composer require iseazy/security
```

2. Define las variables de entorno necesarias en tu archivo `.env` según los módulos que actives:

**JWT (Keycloak):**
- `IDAM_URI` — URL base del servidor Keycloak
- `IDAM_EXPECTED_ISSUER_URI` — URL del emisor esperado del JWT
- `IDAM_AUDIENCE` — Nombre del **realm** de Keycloak (por defecto: `IsEazy`). Pese al nombre, no es el
  claim `aud`: los clientes aceptados se configuran en `jwt.allowed_clients` (paso 5)

Usa `https` en `IDAM_URI` fuera de una red privada: de ahí se descargan las claves que validan los tokens.

```
# .env
IDAM_URI=https://keycloak.example.com
IDAM_EXPECTED_ISSUER_URI=http://localhost:8118
IDAM_AUDIENCE=IsEazy
```

**API Key:**
```
# .env
API_KEY=your_api_key_here
```

Usa una clave larga y aleatoria (p. ej. `openssl rand -hex 32`). Si `API_KEY` está vacía, toda
autenticación por API Key se rechaza. Un usuario de API Key es un `InternalServiceUser`: se salta
todas las comprobaciones de capabilities.

**Authorization (módulo de capabilities):**
```
# .env
PLATFORM_URL=https://platform.example.com
PLATFORM_SERVICE_API_KEY=your-service-api-key-here
```

`HttpCapabilityProvider` envía `PLATFORM_SERVICE_API_KEY` en la cabecera `X-API-Key`: usa `https` en
`PLATFORM_URL` salvo dentro de una red privada. Nunca sigue redirecciones.

3. Configura el firewall en tu archivo de configuración de seguridad:

```yaml
# config/packages/security.yaml
security:
  firewalls:
    api:
      pattern: ^/api
      stateless: true
      custom_authenticators:
        - Iseazy\Security\Security\JwtAuthenticator
        - Iseazy\Security\Security\ApiKeyAuthenticator
      entry_point: Iseazy\Security\Security\JwtAuthenticator

  access_control:
    - { path: ^/api, roles: ROLE_USER }
```
4. Configura el proveedor de usuarios para usar el servicio de usuario de Iseazy:

- Para JWT, implementa la interfaz `JwtUserFactoryInterface` y crea un servicio que devuelva el usuario basado en el
  payload del JWT.

```php

use Iseazy\Security\Security\IseazyUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;

class UserFactory implements JwtUserFactoryInterface
{
    public function createUser(array $payload): UserInterface
    {
        // Tu lógica para crear o cargar el usuario desde el payload JWT
        return User::createFromPayload($payload);
    }
}
```

- Para API Key, implementa la interfaz `ApiKeyUserFactoryInterface` y crea un servicio que devuelva el usuario basado en
  la clave API.

```php
use Iseazy\Security\Security\ApiKeyUserFactoryInterface;
use Symfony\Component\Security\Core\User\UserInterface;
class ApiKeyUserFactory implements ApiKeyUserFactoryInterface
{
    public function createUser(string $apiKey): UserInterface
    {
        // Tu lógica para crear o cargar el usuario desde la clave API
        return User::createFromApiKey($apiKey);
    }
}
```

5. Crea el archivo de configuración del bundle y activa los módulos que necesites:

```yaml
# config/packages/iseazy_security.yaml
iseazy_security:
    firewall: api   # Firewall protegido por GlobalAuthorizationListener (por defecto: api)
    jwt:
        enabled: true
        user_class: App\Context\Security\Domain\Entity\User
        # Obligatorio con JWT: clientes de Keycloak cuyos access tokens acepta esta API.
        # Se acepta un token si su claim "azp" o uno de sus "aud" está en la lista, y su "typ" es "Bearer".
        # No pongas "account": está en el "aud" de casi todos los tokens del realm.
        allowed_clients:
            - engage-front
    api_key:
        enabled: true
        user_class: App\Context\Security\Domain\Entity\ApiKeyUser
    authorization:
        enabled: false   # Activar solo si usas el módulo de capabilities (ver sección Authorization)
        cache:
            ttl: 900
        http:
            timeout: 3
            fail_mode: closed
```

Cada módulo es independiente: puedes activar solo JWT, solo API Key, solo Authorization, o cualquier combinación.

---

## Authorization (v2.0+)

Starting from version 2.0, this bundle includes a capability-based authorization system. This allows microservices to implement fine-grained access control based on user capabilities and scopes.

### Key Concepts

- **Capability**: A permission to perform an action (e.g., `campaign.edit`, `task.delete`)
- **Scope**: A domain-specific restriction on a capability (e.g., user can only edit campaigns in their organization)
- **CapabilityProvider**: Service that fetches user capabilities from a source (database, HTTP API, cache)
- **CapabilityVoter**: Symfony Security Voter that integrates capabilities into the authorization system
- **CapabilityFilter**: Domain service for filtering restrictive (scoped) capabilities

### Architecture Overview

The authorization system follows **Hexagonal Architecture (Ports and Adapters)**:

- **Domain Layer**: `Capability`, `Capabilities`, `Scope` (models), `CapabilityProvider` interface (port), `CapabilityFilter` (service)
- **Infrastructure Layer**: `HttpCapabilityProvider` (adapter for remote API), `CachedCapabilityProvider` (decorator for caching)
- **UI Layer**: `CapabilityVoter` (Symfony Security integration)

### Installation

```bash
composer require iseazy/security:^2.0
```

### Configuration

Referencia completa de opciones disponibles:

```yaml
# config/packages/iseazy_security.yaml
iseazy_security:
    jwt:
        enabled: false                          # Activar autenticador JWT
        user_class: ~                           # FQCN que implementa JwtUserFactoryInterface
    api_key:
        enabled: false                          # Activar autenticador API Key
        user_class: ~                           # FQCN que implementa ApiKeyUserFactoryInterface
    authorization:
        enabled: false                          # Activar módulo de capabilities
        http:
            timeout: 3                          # Timeout HTTP en segundos (1-30)
            fail_mode: closed                   # 'closed' (denegar) o 'open' (permitir) si Platform no responde
        cache:
            ttl: 900                            # TTL de caché en segundos (0 = sin caché)
```

Para ver la referencia generada por Symfony:

```bash
bin/console config:dump-reference iseazy_security
```

### Usage Scenarios

The bundle supports two main usage scenarios:

#### Scenario 1: Producer (Platform Microservice)

Platform microservice is the **source of truth** for user capabilities. It stores capabilities in its database and provides them to other microservices.

**Step 1:** Implement `CapabilityProvider` using your database.

The port receives only the user and the platform (no roles, since 4.0). The contract your
implementation must honour:

- Calculate the capabilities with the roles **the user has in `$platformId`**, resolved by the
  implementation itself — never with the roles of the token (a user can have different roles in
  each platform).
- **If the user has no access to `$platformId`, return `Capabilities::empty()`.** The platform may
  come from the client (e.g. the `x-platform-id` header): this is what prevents operating on a
  platform the user does not belong to.
- Throw `CapabilityProviderUnavailableException` when the capabilities cannot be determined
  (fail-closed). Never return an empty set on errors.

```php
<?php

declare(strict_types=1);

namespace App\Infrastructure\Authorization;

use Iseazy\Security\Authorization\Domain\Exception\CapabilityProviderUnavailableException;
use Iseazy\Security\Authorization\Domain\Model\Capabilities;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;

final class DatabaseCapabilityProvider implements CapabilityProvider
{
    public function __construct(
        private readonly UserPlatformRoles $userPlatformRoles,
        private readonly CapabilityCalculator $calculator,
    ) {
    }

    public function capabilities(string $userId, string $platformId): Capabilities
    {
        try {
            $roles = $this->userPlatformRoles->rolesIn($userId, $platformId);
            if ($roles === null) {
                return Capabilities::empty(); // no access to this platform
            }

            return $this->calculator->calculate($userId, $platformId, $roles);
        } catch (\Throwable $e) {
            throw new CapabilityProviderUnavailableException($e->getMessage(), 0, $e);
        }
    }
}
```

**Step 2:** Register the provider:

```yaml
# config/services.yaml
services:
    # Register your database provider as the CapabilityProvider port
    Iseazy\Security\Authorization\Domain\Service\CapabilityProvider:
        class: App\Infrastructure\Authorization\DatabaseCapabilityProvider
```

**Step 3:** Use `CapabilityVoter` in your controllers (see [How CapabilityVoter Works](#how-capabilityvoter-works)):

```php
#[Route('/api/campaigns', methods: ['PUT'])]
public function update(PlatformId $platformId): Response
{
    // $platformId is the platform of the request (header), resolved by the microservice
    $this->denyAccessUnlessGranted('capability:edit_campaign@platform:' . $platformId->value());

    // Your logic here
}
```

---

#### Scenario 2: Consumer (Task/Supervisor Microservices)

Task and Supervisor microservices **fetch capabilities from Platform** via HTTP API.

> **Important:** `HttpCapabilityProvider` uses **service-to-service authentication** with an API Key, not user JWT. This allows it to work in background jobs, CLI commands, and workers where no user context exists.

**Step 1:** Register `HttpCapabilityProvider`:

```yaml
# config/services.yaml
services:
    # Base HTTP provider with service-to-service authentication
    Iseazy\Security\Authorization\Infrastructure\HttpCapabilityProvider:
        arguments:
            $platformUrl: '%env(PLATFORM_URL)%'
            $serviceApiKey: '%env(PLATFORM_SERVICE_API_KEY)%'
            $httpClient: '@http_client'
            $logger: '@logger'
            $timeoutSeconds: 3
            $failClosed: true

    # Register as the CapabilityProvider port
    Iseazy\Security\Authorization\Domain\Service\CapabilityProvider:
        alias: Iseazy\Security\Authorization\Infrastructure\HttpCapabilityProvider
```

**Step 2 (Optional):** Add caching with `CachedCapabilityProvider`:

```yaml
# config/services.yaml
services:
    # Base HTTP provider
    Iseazy\Security\Authorization\Infrastructure\HttpCapabilityProvider:
        arguments:
            $platformUrl: '%env(PLATFORM_URL)%'
            $serviceApiKey: '%env(PLATFORM_SERVICE_API_KEY)%'
            $httpClient: '@http_client'
            $logger: '@logger'
            $timeoutSeconds: 3
            $failClosed: true

    # Cached decorator
    Iseazy\Security\Authorization\Infrastructure\CachedCapabilityProvider:
        decorates: Iseazy\Security\Authorization\Infrastructure\HttpCapabilityProvider
        arguments:
            $inner: '@.inner'
            $cache: '@cache.app'
            $ttl: '%iseazy_security.authorization.cache.ttl%'

    # Register cached provider as the port
    Iseazy\Security\Authorization\Domain\Service\CapabilityProvider:
        alias: Iseazy\Security\Authorization\Infrastructure\CachedCapabilityProvider
```

**Step 3:** Define Platform API URL and Service API Key:

```bash
# .env
PLATFORM_URL=https://platform.example.com
PLATFORM_SERVICE_API_KEY=your-service-api-key-here
```

**Step 4:** Use `CapabilityVoter` in your controllers:

```php
#[Route('/api/tasks/{id}', methods: ['DELETE'])]
public function delete(string $id, PlatformId $platformId): Response
{
    $this->denyAccessUnlessGranted('capability:delete_task@platform:' . $platformId->value());

    // Your logic here
}
```

---

### How CapabilityVoter Works

Attributes have the format `capability:{action}@{scope}:{context1,context2,...}`, with scope
`global`, `platform`, `business` or `hierarchy`. The voter only adapts Symfony Security to
`CapabilityAuthorizer` (application service), which takes the decision:

1. `InternalServiceUser` (service-to-service API key) → **granted**, no capability check.
2. Malformed attribute (including a context that is not a single id `[A-Za-z0-9._-]+` or `*`), or
   a user that does not implement `AuthorizationUser` → **denied**.
3. **Platform of the check** — always explicit, never the roles of the token:
   - `platform` scope: each context of the attribute is its own platform.
     `capability:view_business@platform:B` is decided with the user's capabilities **in B**,
     whatever the platform of the JWT. Pass the platform of the request (or of the record) already
     validated as an id, never the one of the token and never a raw header: the voter splits the
     context on commas, so `B,A` would be decided on B or A.
     With several contexts the provider is asked once per platform.
   - `global`, `business`, `hierarchy` (or `platform` with a `*` context): pass a `PlatformSubject`
     as subject. It **must be the platform the checked contexts belong to**: for `business` and
     `hierarchy`, the platform of that business or hierarchy (of the record), not just the platform
     of the request (see the matching rule below). Build it with an id you have already resolved
     and validated: it rejects `*`, comma-separated lists and spaces. Without a `PlatformSubject`
     the check is **denied** (error `capability_voter_no_platform`): the platform of the token is
     never used.
4. `CapabilityAuthorizer::isGranted($userId, $platformId, $action, $scope, $contextIds)` asks
   `CapabilityProvider::capabilities($userId, $platformId)` and grants if any of those capabilities
   matches any requested context.

**Matching rule** (`Capability::matches($action, $scope, $contextId)`), all three conditions:

- same action;
- the capability scope covers the requested one: `global` covers all, `platform` covers
  `platform`, `business` and `hierarchy`, `business` and `hierarchy` only themselves;
- the capability context contains the requested context id, or `*`.

So covering the scope is not enough: `view_user@platform:[plat-A]` does **not** grant
`view_user@business:biz-1`, because `biz-1` is not in its context. `view_user@global:*`,
`view_user@platform:*` or `view_user@business:*` do grant it — for any business. Since the
capabilities are the ones the user has in the `PlatformSubject` platform, a wrong subject (e.g.
the request platform A for a business of B) lets a wildcard the user holds in A grant the business
of B.

**Build attributes with request values through `CapabilityAttribute::of()`**, never by
concatenating strings: the voter grants when ANY context matches, so a header `victim,mine`
concatenated into `capability:x@platform:` would be granted by `mine`. `CapabilityAttribute::of()`
throws `InvalidArgumentException` on any context that is not a single id.

```php
use Iseazy\Security\Authorization\Domain\Model\Scope;
use Iseazy\Security\Authorization\UI\Voter\CapabilityAttribute;

$this->denyAccessUnlessGranted(CapabilityAttribute::of('edit_task', Scope::PLATFORM, $platformId));
```

```php
use Iseazy\Security\Authorization\UI\Voter\PlatformSubject;

$this->denyAccessUnlessGranted('capability:view_business@platform:' . $platformId);
// $business->platformId(): the platform the business belongs to
$this->denyAccessUnlessGranted('capability:view_user@business:' . $business->id(), new PlatformSubject($business->platformId()));
$this->denyAccessUnlessGranted('capability:manage_business@global:*', new PlatformSubject($platformId));
```

**Fail-closed:** no `CapabilityProvider` registered, provider unavailable or any error → **denied**,
logged by `CapabilityAuthorizer` (`capability_authorizer_no_provider`,
`capability_authorizer_provider_unavailable`, `capability_authorizer_unexpected_error`, with
`user_id`, `platform_id`, `action`, `scope` and `context_ids`). The voter is always active: there is
no option to disable it (`voter_enabled` was removed in 4.0). A microservice that does not want
capability checks simply does not use `capability:` attributes.

**Outside the voter:** inject `CapabilityAuthorizer` (autowired by type) to take the same decision
in application services, e.g. when the check needs domain rules of your own on top of it.

### User Implementation

Your User class must implement `AuthorizationUser`:

```php
<?php

declare(strict_types=1);

namespace App\Domain\User;

use Iseazy\Security\Authorization\Domain\Service\AuthorizationUser;
use Symfony\Component\Security\Core\User\UserInterface;

final class User implements UserInterface, AuthorizationUser
{
    public function __construct(
        private readonly string $id,
        private readonly string $email,
        private readonly array $roles
    ) {
    }

    public function id(): string
    {
        return $this->id;
    }

    public function getUserIdentifier(): string
    {
        return $this->email;
    }

    public function getRoles(): array
    {
        return $this->roles;
    }

    public function eraseCredentials(): void
    {
        // Nothing to erase
    }
}
```

### Advanced: Custom Scope Filtering

By default, `CapabilityFilter` performs simple string matching. For custom scope filtering logic, extend `CapabilityFilter`:

```php
<?php

declare(strict_types=1);

namespace App\Domain\Authorization;

use Iseazy\Security\Authorization\Domain\Service\CapabilityFilter as BaseCapabilityFilter;
use Iseazy\Security\Authorization\Domain\Model\Capabilities;

final class CustomCapabilityFilter extends BaseCapabilityFilter
{
    public function filterRestrictive(Capabilities $capabilities, string $capabilityName, mixed $subject): Capabilities
    {
        // Your custom filtering logic
        // Example: Parse scope as JSON, extract filters, apply to subject
        
        return parent::filterRestrictive($capabilities, $capabilityName, $subject);
    }
}
```

Then register your custom filter:

```yaml
services:
    Iseazy\Security\Authorization\Domain\Service\CapabilityFilter:
        class: App\Domain\Authorization\CustomCapabilityFilter
```

### Error Handling

- **HTTP timeout**: Configurable via `iseazy_security.authorization.http.timeout`
- **Platform unavailable**: Behavior controlled by `fail_mode`:
  - `closed` (default): Deny access when Platform is unreachable (fail-safe)
  - `open`: Allow access when Platform is unreachable (fail-open, use with caution)
- **Cache miss**: `CachedCapabilityProvider` transparently fetches from HTTP if cache miss

### Performance Recommendations

1. **Use caching in consumer microservices**: Reduces HTTP calls to Platform
2. **Tune cache TTL**: Balance between freshness and performance. A revoked capability stays
   granted until its cache entry expires, so keep the TTL short for sensitive actions. Whoever can
   write to the cache pool can grant capabilities: keep the cache server private
3. **Monitor HTTP timeouts**: Adjust timeout based on network latency
4. **Use fail-closed mode in production**: Safer default (deny on error)

### Debugging

Enable debug mode to see voter decisions:

```yaml
# config/packages/dev/security.yaml
security:
    enable_authenticator_manager: true
    # Add this for voter debugging
    access_decision_manager:
        strategy: unanimous
        allow_if_all_abstain: false
        allow_if_equal_granted_denied: true
```

Check logs for voter decisions:

```bash
tail -f var/log/dev.log | grep CapabilityVoter
```

### Migration from v3.x to v4.0

See the "Upgrade from 3.x" section of [CHANGELOG.md](CHANGELOG.md): remove `voter_enabled`, drop
`$roles` from your own `CapabilityProvider` (roles of the user in the requested platform, empty set
without access) and pass the platform of the request in `capability:` attributes.

### Migration from v1.x to v2.0

**Cambio de configuración requerido.** El formato del bloque `iseazy_security` cambió en v2.0.

**Antes (v1.x):**
```yaml
iseazy_security:
    jwt_user_class: App\Security\User
    api_key_user_class: App\Security\ApiKeyUser
```

**Después (v2.0):**
```yaml
iseazy_security:
    jwt:
        enabled: true
        user_class: App\Security\User
    api_key:
        enabled: true
        user_class: App\Security\ApiKeyUser
```

**Para adoptar el módulo de Authorization:**

1. Actualiza a `iseazy/security:^2.0`
2. Elige tu escenario (Productor o Consumidor, ver secciones anteriores)
3. Implementa y registra tu `CapabilityProvider`
4. Haz que tu clase User implemente `AuthorizationUser`
5. Activa el módulo: `authorization.enabled: true`
6. Usa `$this->denyAccessUnlessGranted('capability.name', $subject)` en los controladores

**Antes (v1.x) — check manual:**
```php
if (!$this->userHasCapability($user, 'campaign.edit')) {
    throw new AccessDeniedException();
}
```

**Después (v2.0) — integración con Symfony Security:**
```php
$this->denyAccessUnlessGranted('campaign.edit', $campaignId);
```

### Troubleshooting

**Problem:** `CapabilityVoter` not found
- **Solution:** Ensure `config/authorization.yaml` is loaded. Check `bin/console debug:container CapabilityVoter`

**Problem:** HTTP timeout errors
- **Solution:** Increase `iseazy_security.authorization.http.timeout` or check Platform API availability

**Problem:** User denied access despite having capability
- **Solution:** Check if capability has a scope. Enable voter debugging to see decision logs.

**Problem:** Capabilities not cached
- **Solution:** Ensure `CachedCapabilityProvider` is registered and decorates `HttpCapabilityProvider`

---

## Contributing

Contributions are welcome. Please follow PSR-12 coding standards and include tests for new features.

### Running tests and code style with Docker

If your local PHP lacks an extension PHPUnit needs (e.g. `mbstring`), run everything in Docker.
The official `composer` image ships PHP with all the required extensions and needs no file from
this repository. Run from the repository root:

```bash
# Install dependencies (first time, or after changing composer.json)
docker run --rm -v "$PWD":/app -w /app composer:2 composer install

# Tests
docker run --rm -v "$PWD":/app -w /app composer:2 vendor/bin/phpunit

# Single test
docker run --rm -v "$PWD":/app -w /app composer:2 vendor/bin/phpunit tests/Authorization/Voter/CapabilityVoterTest.php

# Code style (PSR-12) check and auto-fix
docker run --rm -v "$PWD":/app -w /app composer:2 composer cs
docker run --rm -v "$PWD":/app -w /app composer:2 composer cbf
```

If you have the local `docker-compose.yaml` with the `php_security` service (not versioned: it is
in `.gitignore`), the equivalent is `docker compose run --rm -T php_security sh -c "XDEBUG_MODE=off vendor/bin/phpunit"`.

## License

This bundle is proprietary software owned by IsEazy.
