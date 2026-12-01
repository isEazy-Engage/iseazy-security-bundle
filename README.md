# Iseazy Security Bundle

Autenticación (JWT de Keycloak y API Key) y autorización por capabilities para los microservicios de
IsEazy. El bundle es igual en todos los microservicios; lo único que cambia es **de dónde salen las
capabilities** de un usuario:

- **Platform** las calcula desde su base de datos: registra su propio `CapabilityProvider`.
- **El resto** se las pide a Platform por HTTP: usan el `HttpCapabilityProvider` del bundle.

Reparto de responsabilidades:

| Quién | Responsabilidad |
|---|---|
| Este bundle | Autenticación, scopes, formato de las capabilities, cómo se decide un permiso, el voter, el contrato del provider y el cliente HTTP hacia Platform |
| Platform | Qué roles tiene un usuario en una plataforma y qué capabilities dan (la fuente de verdad) |
| Cada microservicio | Qué acción exige cada endpoint y **en qué plataforma** se comprueba (la resuelve él: cabecera, ruta, registro…). En `business`/`hierarchy`, siempre la plataforma del registro |

---

## Instalación

```bash
composer require iseazy/security
```

### 1. Variables de entorno

| Variable | Módulo | Descripción |
|---|---|---|
| `IDAM_URI` | `jwt` | URL base de Keycloak, de donde se descargan las claves (usa `https` fuera de una red privada) |
| `IDAM_EXPECTED_ISSUER_URI` | `jwt` | URL del emisor esperado en el claim `iss` |
| `IDAM_AUDIENCE` | `jwt` | Nombre del **realm** de Keycloak (p. ej. `IsEazy`). Pese al nombre, no es el claim `aud` |
| `API_KEY` | `api_key` | Clave que deben enviar otros servicios en `X-API-Key`. Larga y aleatoria (`openssl rand -hex 32`); si está vacía, se rechaza toda autenticación por API Key |
| `API_KEY_ALTERNATIVE` | `api_key` | Opcional. Segunda clave aceptada, solo durante una rotación (ver abajo). Si no existe, se ignora |
| `PLATFORM_URL` | `authorization.http` | URL base de Platform (usa `https` fuera de una red privada) |
| `PLATFORM_SERVICE_API_KEY` | `authorization.http` | Clave que se envía a Platform en `X-API-Key` |

Se acepta el access token de cualquier cliente del realm (hay un cliente por marca). Solo se aceptan
access tokens (`typ: Bearer`) con `exp`: los ID tokens, los refresh tokens y los tokens sin caducidad
se rechazan.

Las claves públicas (JWKS) se descargan de `IDAM_URI` y se cachean 5 minutos en `cache.app`, con una
clave propia de cada Keycloak y realm. Solo se usan las claves de firma (`use: sig`). Si llega un
token con un `kid` desconocido (Keycloak acaba de rotar la clave), se vuelven a descargar como mucho
una vez cada 30 segundos.

**`IDAM_URI` tiene que ser `https` en producción**: quien responda en esa URL decide qué tokens son
válidos. Por defecto se exige `https` salvo con `kernel.debug` (dev y test); si no, se rechazan todos
los tokens y se registra el error `IDAM_URI is not https`. En una red privada se puede desactivar con
`jwt.require_https: false`.

#### API Key entre microservicios: modelo actual y riesgo aceptado

La API Key es hoy la forma de que un microservicio llame a otro **sin usuario autenticado** (workers,
comandos, llamadas internas). Funciona así, y es una decisión consciente:

- Una sola clave (`API_KEY`) compartida por los microservicios (y Kong): cada uno la usa para llamar
  a los demás y para aceptar sus llamadas.
- El usuario de API Key es un `InternalServiceUser`: el voter le concede **cualquier** capability sin
  comprobar nada, y los microservicios le dan `ROLE_INTERNAL`, que hereda `ROLE_SUPER_ADMIN`. Actúa
  como manager de **cualquier plataforma**.

Riesgo aceptado: quien obtenga la clave tiene acceso total a todas las plataformas en todos los
microservicios; los logs no distinguen qué microservicio llamó; cambiar la clave exige cambiarla a
la vez en todos. Mientras sea así:

- La clave es un secreto de máximo nivel: larga y aleatoria (`openssl rand -hex 32`), solo en el
  gestor de secretos, nunca en `.env` versionados, workflows ni logs.
- Los endpoints internos solo deben ser accesibles desde la red interna.

**Rotar la clave sin cortes.** Se cambian los valores de los secretos, microservicio a
microservicio; el código no cambia (cada uno envía siempre `API_KEY`):

| Paso | `API_KEY` (se envía y se acepta) | `API_KEY_ALTERNATIVE` (solo se acepta) |
|---|---|---|
| 1. Aceptar las dos (en todos) | antigua | nueva |
| 2. Enviar la nueva (en todos) | nueva | antigua |
| 3. Retirar la antigua (en todos) | nueva | — |

No se pasa al paso siguiente hasta que todos los microservicios (y Kong) han hecho el anterior. Si
las variables llegan al contenedor por nombre (workflow de despliegue, `ARG` del Dockerfile),
añade allí también `API_KEY_ALTERNATIVE` antes de la primera rotación.

La alternativa, una clave por microservicio llamante con solo los roles que necesita, está
identificada (auditoría de seguridad 2026-11-27, SEC-012) y queda pendiente por su alcance: bundle,
todos los microservicios y Kong.

### 2. Configuración del bundle

Cada sección se activa solo con escribirla (`enabled: true` sigue valiendo).

```yaml
# config/packages/iseazy_security.yaml — microservicio que pide las capabilities a Platform
iseazy_security:
    jwt:     { user_class: App\Security\User }
    api_key: { user_class: App\Security\ApiKeyUser }
    authorization:
        http: ~        # usa PLATFORM_URL y PLATFORM_SERVICE_API_KEY
```

```yaml
# config/packages/iseazy_security.yaml — Platform
iseazy_security:
    jwt:     { user_class: App\Security\User }
    api_key: { user_class: App\Security\ApiKeyUser }
    authorization: ~   # usa el CapabilityProvider de la aplicación (ver «Provider propio»)
```

Referencia completa, con los valores por defecto:

```yaml
iseazy_security:
    jwt:
        user_class: ~              # obligatorio: FQCN que implementa JwtUserFactoryInterface
        require_https: ~           # null: https obligatorio salvo con kernel.debug; true/false: siempre/nunca
    api_key:
        user_class: ~              # obligatorio: FQCN que implementa ApiKeyUserFactoryInterface
    authorization:
        http:                      # solo si las capabilities vienen de Platform
            platform_url: '%env(PLATFORM_URL)%'
            service_api_key: '%env(PLATFORM_SERVICE_API_KEY)%'
            timeout: 3             # segundos (1-30)
        cache:                     # se aplica a cualquier provider
            ttl: 900               # segundos; 0 la desactiva
            pool: cache.app        # pool PSR-6 del microservicio
```

**La caché la decide cada microservicio en un único sitio**, su `config/packages/cache.yaml`: el
bundle usa `cache.app`, así que si el microservicio la pone en Redis (`app: cache.adapter.redis`),
las capabilities también van a Redis. `cache.pool` solo hace falta para separarlas en un pool
dedicado, que también se define en `cache.yaml`. Con varias instancias del microservicio, usa un
backend compartido (Redis): con el de ficheros por defecto, cada instancia tiene su propia caché y
una invalidación solo llega a una de ellas.

**Invalidar.** Cuando cambian las capabilities de un usuario (se concede o revoca un rol o una
capability), inyecta `CapabilityCacheInvalidator` y llama a
`invalidate($userId, $platformId)`; si no, el cambio tarda hasta `ttl` segundos en aplicarse. El
bundle lo registra siempre (con la caché desactivada no hace nada). Solo alcanza la caché del
microservicio que lo llama.

`bin/console config:dump-reference iseazy_security` muestra la referencia generada.

**Comprobaciones al arrancar.** Con `authorization` activada tiene que haber exactamente un
`CapabilityProvider`: si no hay ninguno, o están `http` y uno propio a la vez, el contenedor no
compila y el error lo explica. Sin `authorization`, toda comprobación `capability:` se deniega.

### 3. Firewall y `access_control`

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
        # Las excepciones públicas, ANTES: Symfony aplica la primera regla que coincide
        # - { path: ^/api/v1/public, roles: PUBLIC_ACCESS }
        - { path: ^/api, roles: IS_AUTHENTICATED }
```

**La regla `access_control` de la API es obligatoria**: es lo que exige un usuario autenticado en
todas las rutas (sin token, 401). El bundle no lo hace por su cuenta. `IS_AUTHENTICATED` no depende
de la jerarquía de roles; `ROLE_USER` también vale si todos los usuarios, incluido el de API Key,
lo alcanzan. Un test que llame a una ruta de `/api` sin token y espere 401 protege contra olvidarla.

### 4. Clases de usuario

```php
use Iseazy\Security\Security\JwtUserFactoryInterface;
use Symfony\Component\Security\Core\User\UserInterface;

final class User implements JwtUserFactoryInterface
{
    public static function createFromJwtPayload(array $payload): UserInterface
    {
        return new self(/* $payload['sub'], ... */);
    }

    public function userId(): string { /* id del usuario (sub del JWT) */ }
    // + UserInterface: getRoles(), getUserIdentifier(), eraseCredentials()
}
```

```php
use Iseazy\Security\Security\ApiKeyUserFactoryInterface;
use Symfony\Component\Security\Core\User\UserInterface;

final class ApiKeyUser implements ApiKeyUserFactoryInterface
{
    public static function createFromApiKey(string $apiKey): UserInterface
    {
        return new self();
    }
    // + UserInterface: getRoles() (p. ej. ['ROLE_INTERNAL']), getUserIdentifier(), eraseCredentials()
}
```

El bundle no pide la plataforma al usuario: la plataforma de cada comprobación la pasa el
microservicio, y el bundle nunca usa por su cuenta la del token. Qué plataforma pasar:

- **Scope `platform`** (`@platform:{id}`): la que el microservicio considere (cabecera, ruta e
  incluso la del JWT como fallback). No permite escalar privilegios: se decide con los roles que el
  usuario tiene **en esa plataforma** y, si no tiene acceso, se deniega.
- **Scope `business` / `hierarchy`** (`PlatformSubject`): **siempre la plataforma del registro** (del
  negocio o del nodo), leída de base de datos. Nunca la de la petición ni la del token: un comodín
  que el usuario tenga en la plataforma A le concedería un negocio de la plataforma B.

---

## Authorization

### Key Concepts

- **Capability**: permission to perform an action with a scope over some contexts
  (`view_user@business:biz-a,biz-b`)
- **Scope**: `global` > `platform` > `business` / `hierarchy` (see the matching rule below)
- **CapabilityProvider**: the port that returns the capabilities of a user in a platform
- **CapabilityAuthorizer**: the decision, shared by the voter and by any code outside Symfony Security
- **CapabilityVoter**: Symfony Security integration (`capability:` attributes)
- **CapabilityFilter**: removes the capabilities made redundant by a less restrictive one

### Architecture Overview

Hexagonal Architecture (Ports and Adapters):

- **Domain**: `Capability`, `Capabilities`, `Scope`, `CapabilityProvider` (port), `CapabilityFilter`
- **Application**: `CapabilityAuthorizer`
- **Infrastructure**: `HttpCapabilityProvider` (Platform API), `CachedCapabilityProvider` (cache,
  applied by the bundle to any provider)
- **UI**: `CapabilityVoter`, `PlatformSubject`, `CapabilityAttribute`

### Provider propio (Platform)

The port receives only the user and the platform. The contract your implementation must honour:

- Calculate the capabilities with the roles **the user has in `$platformId`**, resolved by the
  implementation itself — never with the roles of the token (a user can have different roles in
  each platform).
- **If the user has no access to `$platformId`, return `Capabilities::noAccess()`.** The platform
  may come from the client: this is what prevents operating on a platform the user does not belong
  to. `Capabilities::empty()` means something else: access to the platform but no capabilities (the
  usual case of a plain user). Callers that need to know whether the user belongs to the platform
  ask `hasPlatformAccess()`.
- Throw `CapabilityProviderUnavailableException` when the capabilities cannot be determined
  (fail-closed). Never return an empty set on errors.
- Do not cache: the bundle applies `authorization.cache` to whichever provider is used. When the
  capabilities of a user change, call `CapabilityCacheInvalidator::invalidate($userId, $platformId)`.

```php
use Iseazy\Security\Authorization\Domain\Exception\CapabilityProviderUnavailableException;
use Iseazy\Security\Authorization\Domain\Model\Capabilities;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;
use Symfony\Component\DependencyInjection\Attribute\AsAlias;

#[AsAlias(CapabilityProvider::class)]
final class DatabaseCapabilityProvider implements CapabilityProvider
{
    public function capabilities(string $userId, string $platformId): Capabilities
    {
        try {
            $roles = $this->userPlatformRoles->rolesIn($userId, $platformId);
            if ($roles === null) {
                return Capabilities::noAccess(); // no access to this platform
            }

            return $this->calculator->calculate($userId, $platformId, $roles);
        } catch (\Throwable $e) {
            throw new CapabilityProviderUnavailableException($e->getMessage(), 0, $e);
        }
    }
}
```

The port is in a vendor namespace, so Symfony does not alias it automatically: bind it with
`#[AsAlias(CapabilityProvider::class)]` on the class (as above) or in `config/services.yaml`:

```yaml
Iseazy\Security\Authorization\Domain\Service\CapabilityProvider:
    alias: App\Infrastructure\Authorization\DatabaseCapabilityProvider
```

### Provider HTTP (resto de microservicios)

With `authorization.http`, the bundle registers `HttpCapabilityProvider`, which calls
`GET {PLATFORM_URL}/internal/api/v1/users/{userId}/capabilities?platformUid={platformId}` with
`X-API-Key: {PLATFORM_SERVICE_API_KEY}`. It uses service credentials, not the user JWT, so it also
works in background jobs, CLI commands and workers. It never follows redirects, retries once on a
timeout or a 5xx, and any other error makes the check deny.

The endpoint must answer `200` with this body:

```json
{
    "hasAccess": true,
    "capabilities": [
        { "capability": "view_business", "scope": "business", "context": ["biz-a"] }
    ]
}
```

`hasAccess` (boolean, required) says whether the user has access to the platform: `false` returns
`Capabilities::noAccess()` and the capabilities are ignored. Without a boolean `hasAccess` the
response is malformed and the provider is unavailable (fail-closed), so Platform must serve the
field before the consumers are deployed with this version.

### Usage

```php
use Iseazy\Security\Authorization\Domain\Model\Scope;
use Iseazy\Security\Authorization\UI\Voter\CapabilityAttribute;

#[Route('/api/tasks/{id}', methods: ['DELETE'])]
public function delete(string $id, PlatformId $platformId): Response
{
    // $platformId: the platform of the request, resolved by the microservice
    $this->denyAccessUnlessGranted(CapabilityAttribute::of('delete_task', Scope::PLATFORM, $platformId->value()));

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

**Fail-closed:** authorization not configured, provider unavailable or any error → **denied**,
logged by `CapabilityAuthorizer` (`capability_authorizer_no_provider`,
`capability_authorizer_provider_unavailable`, `capability_authorizer_unexpected_error`, with
`user_id`, `platform_id`, `action`, `scope` and `context_ids`). The voter is always active: there is
no option to disable it (`voter_enabled` was removed in 4.0). A microservice that does not want
capability checks simply does not use `capability:` attributes.

**Outside the voter:** inject `CapabilityAuthorizer` (autowired by type) to take the same decision
in application services, e.g. when the check needs domain rules of your own on top of it.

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

- **HTTP timeout**: `iseazy_security.authorization.http.timeout` (retried once)
- **Platform unavailable, redirect or invalid response**: the check is **denied** (always fail-closed;
  there is no option to allow on errors)
- **Cache**: errors of the cache pool fall back to the provider; provider errors are never cached

### Performance Recommendations

1. **Use caching in consumer microservices**: Reduces HTTP calls to Platform
2. **Tune cache TTL**: Balance between freshness and performance. A revoked capability stays
   granted until its cache entry expires, so keep the TTL short for sensitive actions. Whoever can
   write to the cache pool can grant capabilities: keep the cache server private
3. **Monitor HTTP timeouts**: Adjust timeout based on network latency
4. **Use a dedicated cache pool** (`authorization.cache.pool`) to size and isolate it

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

See the "Upgrade from 3.x" section of [CHANGELOG.md](CHANGELOG.md). In short: simplify
`iseazy_security.yaml` (`authorization.http` instead of your own `HttpCapabilityProvider` services),
keep the `access_control` rule of the API, remove `platformId()` from your user classes, drop
`$roles` from your own `CapabilityProvider` and pass an explicit platform in every check.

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

**Problem:** the container does not compile: `iseazy_security.authorization is enabled but there is no ...CapabilityProvider`
- **Solution:** enable `authorization.http` (capabilities from Platform) or alias your own provider
  (`#[AsAlias(CapabilityProvider::class)]`). If the microservice makes no capability checks, remove
  the `authorization` section

**Problem:** HTTP timeout errors
- **Solution:** Increase `iseazy_security.authorization.http.timeout` or check Platform API availability

**Problem:** User denied access despite having capability
- **Solution:** Check if capability has a scope. Enable voter debugging to see decision logs.

**Problem:** Capabilities not cached
- **Solution:** check `authorization.cache.ttl` is greater than 0 and the pool exists
  (`bin/console debug:container iseazy_security.cached_capability_provider`)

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
