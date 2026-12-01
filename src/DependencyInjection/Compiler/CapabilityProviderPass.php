<?php

declare(strict_types=1);

namespace Iseazy\Security\DependencyInjection\Compiler;

use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;
use Iseazy\Security\Authorization\Infrastructure\HttpCapabilityProvider;
use LogicException;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;

/**
 * Picks the CapabilityProvider when authorization is enabled, and fails at boot instead of
 * denying every check at runtime:
 *
 * - `authorization.http` → HttpCapabilityProvider (capabilities from Platform).
 * - otherwise → the CapabilityProvider of the application. Symfony registers it automatically
 *   when a single application class implements the interface (e.g. DatabaseCapabilityProvider in
 *   Platform); with several, the application aliases the one to use.
 * - none, or both at once → LogicException.
 */
final class CapabilityProviderPass implements CompilerPassInterface
{
    public const ENABLED_PARAMETER = 'iseazy_security.authorization.enabled';
    public const HTTP_PARAMETER = 'iseazy_security.authorization.http_enabled';

    public function process(ContainerBuilder $container): void
    {
        if (!$container->hasParameter(self::ENABLED_PARAMETER) || !$container->getParameter(self::ENABLED_PARAMETER)) {
            return;
        }

        $useHttp = (bool) $container->getParameter(self::HTTP_PARAMETER);
        $hasApplicationProvider = $container->has(CapabilityProvider::class);

        if ($useHttp && $hasApplicationProvider) {
            throw new LogicException(sprintf(
                'iseazy_security.authorization.http is enabled, but the application also registers a %s.'
                . ' Use only one of them.',
                CapabilityProvider::class
            ));
        }

        if ($useHttp) {
            $container->setAlias(CapabilityProvider::class, HttpCapabilityProvider::class);

            return;
        }

        if (!$hasApplicationProvider) {
            throw new LogicException(sprintf(
                'iseazy_security.authorization is enabled but there is no %s: enable'
                . ' iseazy_security.authorization.http to fetch the capabilities from Platform, or register'
                . ' a service implementing the interface.',
                CapabilityProvider::class
            ));
        }

        $class = $container->findDefinition(CapabilityProvider::class)->getClass();
        if ($class !== null && class_exists($class) && !is_a($class, CapabilityProvider::class, true)) {
            throw new LogicException(sprintf(
                'The service registered as %s (%s) does not implement it.',
                CapabilityProvider::class,
                $class
            ));
        }
    }
}
