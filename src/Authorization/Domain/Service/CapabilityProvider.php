<?php

declare(strict_types=1);

namespace Iseazy\Security\Authorization\Domain\Service;

use Iseazy\Security\Authorization\Domain\Exception\CapabilityProviderUnavailableException;
use Iseazy\Security\Authorization\Domain\Model\Capabilities;

/**
 * Port interface for providing user capabilities from different sources.
 *
 * This interface defines the contract for capability providers that fetch
 * user capabilities from various sources (database, HTTP API, cache, etc.).
 *
 * Implementations must follow a fail-closed security model: if capabilities
 * cannot be determined with certainty, the provider MUST throw an exception
 * rather than returning an empty or partial set of capabilities.
 *
 * Example implementations:
 * - DatabaseCapabilityProvider: Fetches capabilities from local database (Platform microservice)
 * - HttpCapabilityProvider: Fetches capabilities from Platform API (Task/Supervisor microservices)
 */
interface CapabilityProvider
{
    /**
     * Retrieves the capabilities for a given user in a specific platform context.
     *
     * The capabilities MUST be calculated with the roles that the implementation itself
     * resolves for the user in $platformId, never with the roles carried by the token:
     * a user can hold different roles in each platform.
     *
     * PLATFORM ACCESS CONTRACT:
     * If the user has no access to $platformId, implementations MUST return
     * Capabilities::noAccess(). Capabilities::empty() means the user has access but no
     * capabilities. Callers may pass a platform that comes from the client (e.g. a
     * request header), so this is what prevents operating on a platform the user does
     * not belong to: check hasPlatformAccess().
     *
     * FAIL-CLOSED CONTRACT:
     * Implementations MUST throw CapabilityProviderUnavailableException if they cannot
     * determine capabilities with certainty (e.g., database connection failure, HTTP
     * timeout, invalid response). Returning an empty Capabilities set MUST only be done
     * when the provider is certain that the user genuinely has no capabilities.
     *
     * @param string $userId The unique identifier of the user (typically UUID from JWT)
     * @param string $platformId The unique identifier of the platform context (UUID)
     *
     * @return Capabilities The collection of capabilities the user has in this platform
     *
     * @throws CapabilityProviderUnavailableException If capabilities cannot be determined (fail-closed)
     */
    public function capabilities(string $userId, string $platformId): Capabilities;
}
