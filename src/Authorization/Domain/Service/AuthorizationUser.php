<?php

declare(strict_types=1);

namespace Iseazy\Security\Authorization\Domain\Service;

use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Contract for user objects that can be authorized via the CapabilityVoter.
 *
 * This interface defines the minimum information required from a user object
 * to perform capability-based authorization. Each consuming microservice must
 * ensure their User entity (or User adapter) implements this interface.
 *
 * The interface is intentionally minimal and decoupled from any specific
 * authentication mechanism or user storage implementation, making the voter
 * portable across different microservices.
 *
 * Example implementation:
 * ```php
 * final readonly class User implements AuthorizationUser
 * {
 *     public function userId(): string
 *     {
 *         return $this->id;
 *     }
 *
 * }
 * ```
 *
 * The user carries no platform for authorization: the platform of a check is always explicit
 * (the context of a `platform` attribute or a PlatformSubject), resolved by each microservice.
 * For business/hierarchy checks it must be the platform of the record (see PlatformSubject).
 */
interface AuthorizationUser extends UserInterface
{
    /**
     * Returns the unique identifier of the user.
     *
     * This is typically a UUID extracted from the JWT token.
     *
     * @return string The user's unique identifier
     */
    public function userId(): string;
}
