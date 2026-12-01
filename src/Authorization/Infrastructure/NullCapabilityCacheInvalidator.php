<?php

declare(strict_types=1);

namespace Iseazy\Security\Authorization\Infrastructure;

use Iseazy\Security\Authorization\Domain\Service\CapabilityCacheInvalidator;

/**
 * Used when the capability cache of the bundle is disabled: there is nothing to invalidate.
 */
final readonly class NullCapabilityCacheInvalidator implements CapabilityCacheInvalidator
{
    public function invalidate(string $userId, string $platformId): void
    {
    }
}
