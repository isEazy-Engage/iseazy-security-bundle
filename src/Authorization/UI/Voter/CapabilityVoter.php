<?php

declare(strict_types=1);

namespace Iseazy\Security\Authorization\UI\Voter;

use Iseazy\Security\Authorization\Application\CapabilityAuthorizer;
use Iseazy\Security\Authorization\Domain\Model\Scope;
use Iseazy\Security\Authorization\Domain\Service\AuthorizationUser;
use Iseazy\Security\Authorization\Domain\Service\InternalServiceUser;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\Voter;
use Throwable;

/**
 * Symfony Voter that validates capability-based authorization attributes.
 *
 * This voter handles attributes of the format: 'capability:{action}@{scope}:{context}'
 * where:
 * - {action} is the capability action (e.g., 'view_user', 'edit_task')
 * - {scope} is the scope level ('global', 'platform', 'business', 'hierarchy')
 * - {context} is a comma-separated list of context IDs (e.g., 'biz-a', 'biz-a,biz-b')
 *
 * It only adapts Symfony Security to CapabilityAuthorizer, which takes the decision.
 *
 * Platform of the check (explicit, never the roles of the token):
 * - PLATFORM scope: each context of the attribute is its own platform
 *   ('capability:edit_task@platform:B' is decided with the user's capabilities in B,
 *   whatever the platform of the token). With several contexts the provider is asked once per
 *   platform (a cache hit each with CachedCapabilityProvider).
 * - GLOBAL, BUSINESS, HIERARCHY scopes (or PLATFORM with a '*' context): the platform of
 *   the PlatformSubject passed as subject, which MUST be the platform the contexts belong to
 *   (see PlatformSubject). Without it the check is denied (capability_voter_no_platform):
 *   the platform of the token is never used.
 *
 * Build attributes with request values through CapabilityAttribute::of(): the attribute is granted
 * when ANY of its contexts matches, so a raw "victim,mine" value must never be concatenated.
 *
 * Security Model: FAIL-CLOSED
 * - InternalServiceUser → GRANT (service-to-service access, no capability check)
 * - Malformed attribute (including a context that is not a single id) → DENY (log error)
 * - GLOBAL/BUSINESS/HIERARCHY check without PlatformSubject → DENY (log error)
 * - User doesn't implement AuthorizationUser → DENY (log error)
 * - No CapabilityProvider configured, provider unavailable or any error → DENY
 *   (logged by CapabilityAuthorizer)
 *
 * Example usage in controllers:
 * ```php
 * $this->denyAccessUnlessGranted('capability:edit_task@platform:' . $platformId);
 * $this->denyAccessUnlessGranted('capability:view_user@business:biz-123', new PlatformSubject($platformId));
 * $this->denyAccessUnlessGranted('capability:manage_business@global:*', new PlatformSubject($platformId));
 * ```
 *
 * Scope Coverage:
 * Delegated to Capability::matches(). For example, if a user has 'view_user@global:*',
 * they are granted 'view_user@business:biz-a' because GLOBAL scope covers BUSINESS scope.
 *
 * @internal Registered by IseazySecurityExtension; consumers never instantiate it.
 */
final class CapabilityVoter extends Voter
{
    public const ATTRIBUTE_PREFIX = 'capability:';

    /**
     * Regex pattern for parsing capability attributes.
     *
     * Format: capability:{action}@{scope}:{context1,context2,...}
     * - action: alphanumeric with underscores
     * - scope: global|platform|business|hierarchy
     * - context: comma-separated ids (see CapabilityAttribute::CONTEXT_PATTERN) or wildcard (*);
     *   any other context makes the attribute malformed (deny)
     */
    private const ATTRIBUTE_PATTERN = '/^capability:([a-z_]+)@(global|platform|business|hierarchy):(.+)$/iD';

    private const WILDCARD = '*';

    public function __construct(
        private readonly CapabilityAuthorizer $authorizer,
        private readonly LoggerInterface $logger = new NullLogger(),
    ) {
    }

    /**
     * Returns true only if the attribute is a string starting with 'capability:'.
     *
     * @param string $attribute The security attribute to check
     * @param mixed $subject The subject (a PlatformSubject, or anything else, ignored here)
     */
    protected function supports(string $attribute, mixed $subject): bool
    {
        return str_starts_with($attribute, self::ATTRIBUTE_PREFIX);
    }

    /**
     * @param string $attribute The capability attribute to check
     * @param mixed $subject PlatformSubject, required for GLOBAL/BUSINESS/HIERARCHY checks
     * @param TokenInterface $token The security token containing the user
     * @param Vote|null $vote Optional vote object to attach reasons (Symfony 7.3+)
     */
    protected function voteOnAttribute(
        string $attribute,
        mixed $subject,
        TokenInterface $token,
        ?Vote $vote = null,
    ): bool {
        try {
            $user = $token->getUser();

            // Internal service accounts bypass capability checks
            if ($user instanceof InternalServiceUser) {
                $this->logger->debug('capability_voter_internal_service_granted', ['attribute' => $attribute]);
                return true;
            }

            $parsed = $this->parseAttribute($attribute);
            if ($parsed === null) {
                $this->logger->error('capability_voter_malformed_attribute', ['attribute' => $attribute]);
                return false;
            }

            ['action' => $action, 'scope' => $scope, 'contextIds' => $contextIds] = $parsed;

            if (!$user instanceof AuthorizationUser) {
                $this->logger->error('capability_voter_user_not_authorization_user', [
                    'attribute' => $attribute,
                    'user_class' => $user === null ? 'null' : $user::class,
                ]);
                return false;
            }

            if ($scope === Scope::PLATFORM && !in_array(self::WILDCARD, $contextIds, true)) {
                // Each context is the platform on which it is decided
                foreach ($contextIds as $platformId) {
                    if ($this->authorizer->isGranted($user->userId(), $platformId, $action, $scope, [$platformId])) {
                        return true;
                    }
                }

                return false;
            }

            // The platform must be explicit: never the platform of the token (see PlatformSubject)
            if (!$subject instanceof PlatformSubject) {
                $this->logger->error('capability_voter_no_platform', ['attribute' => $attribute]);
                return false;
            }

            return $this->authorizer->isGranted(
                $user->userId(),
                $subject->platformId,
                $action,
                $scope,
                $contextIds
            );
        } catch (Throwable $e) {
            // Fail-closed: unexpected error, deny access
            $this->logger->error('capability_voter_unexpected_error', [
                'attribute' => $attribute,
                'exception' => $e->getMessage(),
                'exception_class' => $e::class,
            ]);
            return false;
        }
    }

    /**
     * Parses a capability attribute into its components.
     *
     * Expected format: 'capability:{action}@{scope}:{context1,context2,...}'
     *
     * @return array{action: string, scope: Scope, contextIds: string[]}|null
     *         Returns null if parsing fails or scope is invalid
     */
    private function parseAttribute(string $attribute): ?array
    {
        if (preg_match(self::ATTRIBUTE_PATTERN, $attribute, $matches) !== 1) {
            return null;
        }

        $action = $matches[1];
        $scopeValue = strtolower($matches[2]);
        $contextString = $matches[3];

        try {
            $scope = Scope::from($scopeValue);
        } catch (\ValueError) {
            return null;
        }

        $contextIds = array_filter(
            array_map('trim', explode(',', $contextString)),
            static fn(string $id): bool => $id !== ''
        );

        if ($contextIds === []) {
            return null;
        }

        foreach ($contextIds as $contextId) {
            if (!CapabilityAttribute::isValidContext($contextId)) {
                return null;
            }
        }

        return [
            'action' => $action,
            'scope' => $scope,
            'contextIds' => array_values($contextIds), // Reindex after filter
        ];
    }
}
