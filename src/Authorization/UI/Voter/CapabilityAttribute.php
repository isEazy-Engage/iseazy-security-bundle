<?php

declare(strict_types=1);

namespace Iseazy\Security\Authorization\UI\Voter;

use InvalidArgumentException;
use Iseazy\Security\Authorization\Domain\Model\Scope;

/**
 * Builds a CapabilityVoter attribute ('capability:{action}@{scope}:{context1,context2,...}') safely.
 *
 * Use it instead of concatenating strings whenever a context comes from the request (route
 * parameter, header, body). The voter grants the attribute when ANY of its contexts matches, so
 * a raw value like "victim-id,my-id" concatenated into the attribute would be granted by "my-id".
 * This builder rejects every context that is not a single id.
 *
 * ```php
 * $this->denyAccessUnlessGranted(CapabilityAttribute::of('edit_task', Scope::PLATFORM, $platformId));
 * $this->denyAccessUnlessGranted(
 *     CapabilityAttribute::of('view_user', Scope::BUSINESS, $businessId),
 *     new PlatformSubject($platformIdOfTheBusiness),
 * );
 * ```
 */
final class CapabilityAttribute
{
    /** A single context id (letters, digits, '.', '_', '-'), or the wildcard '*'. */
    public const CONTEXT_PATTERN = '/^(?:\*|[A-Za-z0-9._-]+)$/D';

    private const ACTION_PATTERN = '/^[a-z_]+$/D';

    private function __construct()
    {
    }

    /**
     * @throws InvalidArgumentException If the action or a context is not valid
     */
    public static function of(string $action, Scope $scope, string ...$contextIds): string
    {
        if (preg_match(self::ACTION_PATTERN, $action) !== 1) {
            throw new InvalidArgumentException('capability_attribute_invalid_action');
        }

        if ($contextIds === []) {
            throw new InvalidArgumentException('capability_attribute_no_context');
        }

        foreach ($contextIds as $contextId) {
            if (!self::isValidContext($contextId)) {
                throw new InvalidArgumentException('capability_attribute_invalid_context');
            }
        }

        return sprintf(
            '%s%s@%s:%s',
            CapabilityVoter::ATTRIBUTE_PREFIX,
            $action,
            $scope->value,
            implode(',', $contextIds)
        );
    }

    public static function isValidContext(string $contextId): bool
    {
        return preg_match(self::CONTEXT_PATTERN, $contextId) === 1;
    }
}
