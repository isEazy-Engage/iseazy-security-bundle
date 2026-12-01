<?php

declare(strict_types=1);

namespace Tests\Fixtures;

use Iseazy\Security\Authorization\Domain\Model\Capabilities;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;

/**
 * CapabilityProvider registered by a consumer, for container wiring tests.
 */
final class StubCapabilityProvider implements CapabilityProvider
{
    public function capabilities(string $userId, string $platformId): Capabilities
    {
        return Capabilities::empty();
    }
}
