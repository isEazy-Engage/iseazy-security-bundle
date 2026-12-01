<?php

declare(strict_types=1);

namespace Iseazy\Security\Security;

use Iseazy\Security\Authorization\Domain\Service\InternalServiceUser;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Note: intentionally does NOT extend AuthorizationUser.
 * API Key users are internal service accounts (InternalServiceUser) and
 * bypass capability checks entirely.
 */
interface ApiKeyUserFactoryInterface extends InternalServiceUser
{
    public static function createFromApiKey(string $apiKey): UserInterface;
}
