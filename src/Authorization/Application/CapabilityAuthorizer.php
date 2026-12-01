<?php

declare(strict_types=1);

namespace Iseazy\Security\Authorization\Application;

use Iseazy\Security\Authorization\Domain\Exception\CapabilityProviderUnavailableException;
use Iseazy\Security\Authorization\Domain\Model\Scope;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Throwable;

/**
 * Decides whether a user holds an action with a scope over some contexts, in a given platform.
 *
 * It is the generic capability decision shared by the CapabilityVoter and by any consumer
 * that needs it outside Symfony Security: it receives ids, knows nothing about tokens,
 * and asks the CapabilityProvider for the user's capabilities in that platform.
 *
 * Security Model: FAIL-CLOSED, never throws
 * - No provider configured → false (warning capability_authorizer_no_provider)
 * - Empty user, invalid platform (empty, '*', comma-separated list or surrounding spaces)
 *   or no contexts → false (warning capability_authorizer_invalid_request)
 * - Provider unavailable → false (warning capability_authorizer_provider_unavailable)
 * - Any other error → false (error capability_authorizer_unexpected_error)
 */
final readonly class CapabilityAuthorizer
{
    public function __construct(
        private ?CapabilityProvider $capabilityProvider,
        private LoggerInterface $logger = new NullLogger(),
    ) {
    }

    /**
     * @param string[] $contextIds Granted if any capability matches any of these contexts
     */
    public function isGranted(
        string $userId,
        string $platformId,
        string $action,
        Scope $scope,
        array $contextIds,
    ): bool {
        $logContext = [
            'user_id' => $userId,
            'platform_id' => $platformId,
            'action' => $action,
            'scope' => $scope->value,
            'context_ids' => $contextIds,
        ];

        if ($this->capabilityProvider === null) {
            $this->logger->warning('capability_authorizer_no_provider', $logContext);
            return false;
        }

        if ($userId === '' || !self::isValidPlatformId($platformId) || $contextIds === []) {
            $this->logger->warning('capability_authorizer_invalid_request', $logContext);
            return false;
        }

        try {
            $capabilities = $this->capabilityProvider->capabilities($userId, $platformId);

            foreach ($capabilities as $capability) {
                foreach ($contextIds as $contextId) {
                    if ($capability->matches($action, $scope, $contextId)) {
                        return true;
                    }
                }
            }

            return false;
        } catch (CapabilityProviderUnavailableException $e) {
            $this->logger->warning('capability_authorizer_provider_unavailable', $logContext + [
                'exception' => $e->getMessage(),
            ]);
            return false;
        } catch (Throwable $e) {
            $this->logger->error('capability_authorizer_unexpected_error', $logContext + [
                'exception' => $e->getMessage(),
                'exception_class' => $e::class,
            ]);
            return false;
        }
    }

    /**
     * A single platform id: never empty, the wildcard, a list or padded with spaces.
     * Same rule as PlatformSubject, so the provider never receives anything else.
     */
    private static function isValidPlatformId(string $platformId): bool
    {
        return $platformId !== ''
            && $platformId !== '*'
            && !str_contains($platformId, ',')
            && trim($platformId) === $platformId;
    }
}
