<?php

declare(strict_types=1);

namespace Iseazy\Security\Authorization\Domain\Service;

/**
 * Port to drop the cached capabilities of a user in a platform.
 *
 * Call it whenever the capabilities of a user change (a role or a capability granted or
 * revoked), so the next check recalculates them instead of waiting for the cache TTL.
 *
 * The bundle registers it always: it removes the entry of the bundle cache
 * (iseazy_security.authorization.cache), or does nothing when that cache is disabled.
 * It only reaches the cache pool of the calling microservice.
 */
interface CapabilityCacheInvalidator
{
    public function invalidate(string $userId, string $platformId): void;
}
