<?php

declare(strict_types=1);

namespace Iseazy\Security\DependencyInjection;

use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;

/**
 * Every section is enabled by writing it (`jwt: { user_class: ... }`, `authorization: ~`);
 * `enabled: true|false` is still accepted.
 *
 * ```yaml
 * iseazy_security:
 *     jwt:     { user_class: App\Security\User }
 *     api_key: { user_class: App\Security\ApiKeyUser }
 *     authorization:
 *         http: ~   # capabilities from Platform (PLATFORM_URL, PLATFORM_SERVICE_API_KEY)
 * ```
 */
final class Configuration implements ConfigurationInterface
{
    public function getConfigTreeBuilder(): TreeBuilder
    {
        $treeBuilder = new TreeBuilder('iseazy_security');
        $rootNode = $treeBuilder->getRootNode();

        $rootNode
            ->children()
                ->append($this->jwtSection())
                ->append($this->userSection(
                    'api_key',
                    'API Key authentication for service-to-service calls (API_KEY)',
                    'ApiKeyUserFactoryInterface'
                ))
                ->arrayNode('authorization')
                    ->info(
                        'Capability-based authorization. Requires exactly one CapabilityProvider: the'
                        . ' HTTP one (http) or the service of the application (e.g. Platform)'
                    )
                    ->canBeEnabled()
                    ->children()
                        ->arrayNode('http')
                            ->info('Fetch the capabilities from the Platform microservice (HttpCapabilityProvider)')
                            ->canBeEnabled()
                            ->children()
                                ->scalarNode('platform_url')
                                    ->defaultValue('%env(PLATFORM_URL)%')
                                    ->cannotBeEmpty()
                                    ->info('Platform base URL (https outside a private network)')
                                ->end()
                                ->scalarNode('service_api_key')
                                    ->defaultValue('%env(PLATFORM_SERVICE_API_KEY)%')
                                    ->cannotBeEmpty()
                                    ->info('API key sent as X-API-Key to the Platform capabilities endpoint')
                                ->end()
                                ->integerNode('timeout')
                                    ->defaultValue(3)
                                    ->min(1)
                                    ->max(30)
                                    ->info('Request timeout in seconds')
                                ->end()
                            ->end()
                        ->end()
                        ->arrayNode('cache')
                            ->info('Cache of the capabilities, applied to any CapabilityProvider')
                            ->addDefaultsIfNotSet()
                            ->children()
                                ->integerNode('ttl')
                                    ->defaultValue(900)
                                    ->min(0)
                                    ->info(
                                        'Seconds (0 disables it). A revoked capability stays granted'
                                        . ' until its entry expires'
                                    )
                                ->end()
                                ->scalarNode('pool')
                                    ->defaultValue('cache.app')
                                    ->cannotBeEmpty()
                                    ->info('PSR-6 cache pool service; keep it private to trusted services')
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
            ->end();

        return $treeBuilder;
    }

    private function jwtSection(): ArrayNodeDefinition
    {
        $node = $this->userSection(
            'jwt',
            'JWT authentication via Keycloak (IDAM_URI, IDAM_EXPECTED_ISSUER_URI, IDAM_AUDIENCE)',
            'JwtUserFactoryInterface'
        );
        $node
            ->children()
                ->booleanNode('require_https')
                    ->defaultNull()
                    ->info(
                        'Require https in IDAM_URI, where the keys that validate the tokens come from.'
                        . ' Default (null): required unless kernel.debug (i.e. in production).'
                        . ' false only on a private network'
                    )
                ->end()
            ->end();

        return $node;
    }

    private function userSection(string $name, string $info, string $factoryInterface): ArrayNodeDefinition
    {
        $node = new ArrayNodeDefinition($name);
        $node
            ->info($info)
            ->canBeEnabled()
            ->children()
                ->scalarNode('user_class')
                    ->defaultNull()
                    ->info(sprintf('Fully qualified class name implementing %s', $factoryInterface))
                ->end()
            ->end()
            ->validate()
                ->ifTrue(static fn(array $section): bool => $section['enabled'] && $section['user_class'] === null)
                ->thenInvalid(sprintf('iseazy_security.%s.user_class is required when it is enabled.', $name))
            ->end();

        return $node;
    }
}
