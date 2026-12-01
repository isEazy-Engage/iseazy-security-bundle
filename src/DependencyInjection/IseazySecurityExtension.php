<?php

declare(strict_types=1);

namespace Iseazy\Security\DependencyInjection;

use Iseazy\Security\Authorization\Application\CapabilityAuthorizer;
use Iseazy\Security\Authorization\Domain\Service\CapabilityCacheInvalidator;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;
use Iseazy\Security\Authorization\Infrastructure\CachedCapabilityProvider;
use Iseazy\Security\Authorization\Infrastructure\HttpCapabilityProvider;
use Iseazy\Security\Authorization\Infrastructure\NullCapabilityCacheInvalidator;
use Iseazy\Security\Authorization\UI\Voter\CapabilityVoter;
use Iseazy\Security\DependencyInjection\Compiler\CapabilityProviderPass;
use Iseazy\Security\Security\ApiKeyAuthenticator;
use Iseazy\Security\Security\JwtAuthenticator;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Loader\YamlFileLoader;
use Symfony\Component\DependencyInjection\Reference;

final class IseazySecurityExtension extends Extension
{
    /** Decorator that caches the capabilities of whichever CapabilityProvider the application uses. */
    public const CACHED_PROVIDER_ID = 'iseazy_security.cached_capability_provider';

    public function getAlias(): string
    {
        return 'iseazy_security';
    }

    public function load(array $configs, ContainerBuilder $container): void
    {
        $loader = new YamlFileLoader($container, new FileLocator(__DIR__ . '/../../config'));
        $loader->load('services.yaml');

        $config = $this->processConfiguration(new Configuration(), $configs);

        $this->registerAuthorization($config['authorization'], $container);

        if ($config['jwt']['enabled']) {
            $container->autowire(JwtAuthenticator::class)
                ->setArgument('$idamUri', '%env(IDAM_URI)%')
                ->setArgument('$expectedIssuerUri', '%env(IDAM_EXPECTED_ISSUER_URI)%')
                ->setArgument('$userFactory', $config['jwt']['user_class'])
                ->setArgument('$audience', '%env(IDAM_AUDIENCE)%')
                ->setArgument(
                    '$allowInsecureIdamUri',
                    $config['jwt']['require_https'] === null ? '%kernel.debug%' : !$config['jwt']['require_https']
                )
                ->addTag('security.authenticator')
                ->addTag('monolog.logger', ['channel' => 'security']);
        }

        if ($config['api_key']['enabled']) {
            $container->autowire(ApiKeyAuthenticator::class)
                ->setArgument('$apiKey', '%env(API_KEY)%')
                ->setArgument('$alternativeApiKey', '%env(default::API_KEY_ALTERNATIVE)%')
                ->setArgument('$userFactory', $config['api_key']['user_class'])
                ->addTag('security.authenticator')
                ->addTag('monolog.logger', ['channel' => 'security']);
        }
    }

    /**
     * The voter and the authorizer are always registered: without authorization (or without a
     * provider) every capability check is denied. Which CapabilityProvider is used, and that there
     * is exactly one, is decided by CapabilityProviderPass once the application services are known.
     *
     * @param array<string, mixed> $config
     */
    private function registerAuthorization(array $config, ContainerBuilder $container): void
    {
        $container->autowire(CapabilityAuthorizer::class)
            ->setArgument(
                '$capabilityProvider',
                new Reference(CapabilityProvider::class, ContainerInterface::NULL_ON_INVALID_REFERENCE)
            )
            ->setArgument('$logger', new Reference('logger'));

        $container->autowire(CapabilityVoter::class)
            ->setArgument('$authorizer', new Reference(CapabilityAuthorizer::class))
            ->setArgument('$logger', new Reference('logger'))
            ->addTag('security.voter');

        $container->setParameter(CapabilityProviderPass::ENABLED_PARAMETER, $config['enabled']);
        $container->setParameter(
            CapabilityProviderPass::HTTP_PARAMETER,
            $config['enabled'] && $config['http']['enabled']
        );

        // Always available, so the application can invalidate whatever the configuration
        $container->register(NullCapabilityCacheInvalidator::class, NullCapabilityCacheInvalidator::class);
        $container->setAlias(CapabilityCacheInvalidator::class, NullCapabilityCacheInvalidator::class);

        if (!$config['enabled']) {
            return;
        }

        if ($config['http']['enabled']) {
            $container->autowire(HttpCapabilityProvider::class)
                ->setArgument('$platformUrl', $config['http']['platform_url'])
                ->setArgument('$serviceApiKey', $config['http']['service_api_key'])
                ->setArgument('$timeoutSeconds', $config['http']['timeout'])
                ->setArgument('$logger', new Reference('logger'));
        }

        if ($config['cache']['ttl'] > 0) {
            $container->register(self::CACHED_PROVIDER_ID, CachedCapabilityProvider::class)
                ->setDecoratedService(CapabilityProvider::class)
                ->setArgument('$inner', new Reference(self::CACHED_PROVIDER_ID . '.inner'))
                ->setArgument('$cache', new Reference($config['cache']['pool']))
                ->setArgument('$ttlSeconds', $config['cache']['ttl'])
                ->setArgument('$logger', new Reference('logger'));
            $container->setAlias(CapabilityCacheInvalidator::class, self::CACHED_PROVIDER_ID);
        }
    }
}
