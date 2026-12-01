<?php

declare(strict_types=1);

namespace Tests;

use Iseazy\Security\Authorization\Application\CapabilityAuthorizer;
use Iseazy\Security\Authorization\Domain\Service\AuthorizationUser;
use Iseazy\Security\Authorization\Domain\Service\CapabilityCacheInvalidator;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;
use Iseazy\Security\Authorization\Infrastructure\CachedCapabilityProvider;
use Iseazy\Security\Authorization\Infrastructure\HttpCapabilityProvider;
use Iseazy\Security\Authorization\Infrastructure\NullCapabilityCacheInvalidator;
use Iseazy\Security\Authorization\UI\Voter\CapabilityVoter;
use Iseazy\Security\DependencyInjection\IseazySecurityExtension;
use Iseazy\Security\IseazySecurityBundle;
use Iseazy\Security\Security\ApiKeyAuthenticator;
use Iseazy\Security\Security\JwtAuthenticator;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Tests\Fixtures\StubCapabilityProvider;

final class IseazySecurityBundleTest extends TestCase
{
    #[Test]
    public function testGetContainerExtensionReturnsCorrectInstance(): void
    {
        $bundle = new IseazySecurityBundle();
        $extension = $bundle->getContainerExtension();
        $this->assertInstanceOf(IseazySecurityExtension::class, $extension);
    }

    #[Test]
    public function testShouldDenyCapabilityChecksWhenAuthorizationIsNotConfigured(): void
    {
        // ARRANGE — e.g. a microservice that only authenticates
        $container = $this->containerWith(config: []);
        $container->getDefinition(CapabilityVoter::class)->setPublic(true);
        $container->compile();

        // ACT
        $result = $container->get(CapabilityVoter::class)->vote(
            $this->tokenOf($this->createStub(AuthorizationUser::class)),
            null,
            ['capability:view_user@platform:plat-1']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testShouldUseTheHttpProviderWithCacheWhenHttpIsEnabled(): void
    {
        // ARRANGE
        $container = $this->containerWith(config: ['authorization' => ['http' => null]]);

        // ACT
        $provider = $this->compiledProvider($container);

        // ASSERT
        $this->assertInstanceOf(CachedCapabilityProvider::class, $provider);
        $this->assertInstanceOf(HttpCapabilityProvider::class, $this->innerOf($provider));
    }

    #[Test]
    public function testShouldReadThePlatformUrlAndKeyFromTheEnvironmentByDefault(): void
    {
        // ACT
        $container = $this->containerWith(config: ['authorization' => ['http' => null]]);

        // ASSERT
        $definition = $container->getDefinition(HttpCapabilityProvider::class);
        $this->assertSame('%env(PLATFORM_URL)%', $definition->getArgument('$platformUrl'));
        $this->assertSame('%env(PLATFORM_SERVICE_API_KEY)%', $definition->getArgument('$serviceApiKey'));
        $this->assertSame(3, $definition->getArgument('$timeoutSeconds'));
    }

    #[Test]
    public function testShouldNotCacheWhenTheTtlIsZero(): void
    {
        // ARRANGE
        $container = $this->containerWith(config: ['authorization' => ['http' => null, 'cache' => ['ttl' => 0]]]);

        // ACT
        $provider = $this->compiledProvider($container);

        // ASSERT
        $this->assertInstanceOf(HttpCapabilityProvider::class, $provider);
    }

    #[Test]
    public function testShouldUseAndCacheTheProviderOfTheApplication(): void
    {
        // ARRANGE — producer with its own CapabilityProvider (e.g. Platform)
        $container = $this->containerWith(config: ['authorization' => null]);
        $container->register(CapabilityProvider::class, StubCapabilityProvider::class);

        // ACT
        $provider = $this->compiledProvider($container);

        // ASSERT
        $this->assertInstanceOf(CachedCapabilityProvider::class, $provider);
        $this->assertInstanceOf(StubCapabilityProvider::class, $this->innerOf($provider));
    }

    #[Test]
    public function testShouldUseTheConfiguredCachePool(): void
    {
        // ARRANGE
        $container = $this->containerWith(config: ['authorization' => ['cache' => ['pool' => 'my_pool']]]);
        $container->register(CapabilityProvider::class, StubCapabilityProvider::class);

        // ASSERT
        $this->assertSame(
            'my_pool',
            (string) $container->getDefinition(IseazySecurityExtension::CACHED_PROVIDER_ID)->getArgument('$cache')
        );
    }

    #[Test]
    public function testShouldInvalidateTheBundleCacheWhenItIsEnabled(): void
    {
        // ARRANGE
        $container = $this->containerWith(config: ['authorization' => null]);
        $container->register(CapabilityProvider::class, StubCapabilityProvider::class);

        // ACT
        $invalidator = $this->compiledInvalidator($container);

        // ASSERT
        $this->assertInstanceOf(CachedCapabilityProvider::class, $invalidator);
    }

    /**
     * @param array<string, mixed> $config
     */
    #[Test]
    #[DataProvider('configurationsWithoutCacheProvider')]
    public function testShouldRegisterANoOpInvalidatorWithoutTheBundleCache(array $config): void
    {
        // ARRANGE
        $container = $this->containerWith(config: $config);
        $container->register(CapabilityProvider::class, StubCapabilityProvider::class);

        // ACT
        $invalidator = $this->compiledInvalidator($container);

        // ASSERT
        $this->assertInstanceOf(NullCapabilityCacheInvalidator::class, $invalidator);
    }

    /**
     * @return array<string, array{config: array<string, mixed>}>
     */
    public static function configurationsWithoutCacheProvider(): array
    {
        return [
            'cache_disabled' => ['config' => ['authorization' => ['cache' => ['ttl' => 0]]]],
            'authorization_disabled' => ['config' => []],
        ];
    }

    #[Test]
    public function testShouldFailAtBootWithoutCapabilityProvider(): void
    {
        // ARRANGE
        $container = $this->containerWith(config: ['authorization' => null]);

        // ASSERT
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('there is no');

        // ACT
        $container->compile();
    }

    #[Test]
    public function testShouldFailAtBootWithHttpAndAnApplicationProvider(): void
    {
        // ARRANGE
        $container = $this->containerWith(config: ['authorization' => ['http' => null]]);
        $container->register(CapabilityProvider::class, StubCapabilityProvider::class);

        // ASSERT
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Use only one of them');

        // ACT
        $container->compile();
    }

    #[Test]
    public function testShouldFailAtBootWhenTheApplicationProviderDoesNotImplementTheInterface(): void
    {
        // ARRANGE
        $container = $this->containerWith(config: ['authorization' => null]);
        $container->register(CapabilityProvider::class, \stdClass::class);

        // ASSERT
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('does not implement it');

        // ACT
        $container->compile();
    }

    #[Test]
    public function testShouldEnableTheAuthenticatorsByWritingTheirSection(): void
    {
        // ACT
        $container = $this->containerWith(config: [
            'jwt' => ['user_class' => 'App\Security\User'],
            'api_key' => ['user_class' => 'App\Security\ApiKeyUser'],
        ]);

        // ASSERT
        $this->assertTrue($container->hasDefinition(JwtAuthenticator::class));
        $this->assertTrue($container->hasDefinition(ApiKeyAuthenticator::class));
        $this->assertSame(
            '%env(default::API_KEY_ALTERNATIVE)%',
            $container->getDefinition(ApiKeyAuthenticator::class)->getArgument('$alternativeApiKey')
        );
    }

    #[Test]
    #[DataProvider('requireHttpsProvider')]
    public function testShouldMapRequireHttpsToTheJwtAuthenticator(?bool $requireHttps, mixed $allowInsecure): void
    {
        // ACT
        $container = $this->containerWith(config: [
            'jwt' => ['user_class' => 'App\Security\User', 'require_https' => $requireHttps],
        ]);

        // ASSERT
        $this->assertSame(
            $allowInsecure,
            $container->getDefinition(JwtAuthenticator::class)->getArgument('$allowInsecureIdamUri')
        );
    }

    /**
     * @return array<string, array{requireHttps: bool|null, allowInsecure: mixed}>
     */
    public static function requireHttpsProvider(): array
    {
        return [
            'default: only in debug' => ['requireHttps' => null, 'allowInsecure' => '%kernel.debug%'],
            'always' => ['requireHttps' => true, 'allowInsecure' => false],
            'private network' => ['requireHttps' => false, 'allowInsecure' => true],
        ];
    }

    #[Test]
    public function testShouldNotRegisterTheAuthenticatorsWithoutTheirSection(): void
    {
        // ACT
        $container = $this->containerWith(config: []);

        // ASSERT
        $this->assertFalse($container->hasDefinition(JwtAuthenticator::class));
        $this->assertFalse($container->hasDefinition(ApiKeyAuthenticator::class));
    }

    #[Test]
    #[DataProvider('authenticatorSectionProvider')]
    public function testShouldRequireTheUserClassOfAnEnabledAuthenticator(string $section): void
    {
        // ASSERT
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($section . '.user_class is required');

        // ACT
        $this->containerWith(config: [$section => null]);
    }

    /**
     * @return array<string, array{section: string}>
     */
    public static function authenticatorSectionProvider(): array
    {
        return ['jwt' => ['section' => 'jwt'], 'api_key' => ['section' => 'api_key']];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[Test]
    #[DataProvider('removedOptionsProvider')]
    public function testShouldRejectTheRemovedOptions(array $config, string $option): void
    {
        // ASSERT
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($option);

        // ACT
        $this->containerWith(config: $config);
    }

    /**
     * @return array<string, array{config: array<string, mixed>, option: string}>
     */
    public static function removedOptionsProvider(): array
    {
        return [
            'voter_enabled' => [
                'config' => ['authorization' => ['voter_enabled' => false]],
                'option' => 'voter_enabled',
            ],
            'fail_mode' => [
                'config' => ['authorization' => ['http' => ['fail_mode' => 'open']]],
                'option' => 'fail_mode',
            ],
            'top_level_platform_url' => [
                'config' => ['authorization' => ['platform_url' => 'https://platform.test']],
                'option' => 'platform_url',
            ],
            'firewall' => ['config' => ['firewall' => 'api'], 'option' => 'firewall'],
        ];
    }

    /**
     * Container of a minimal application: the bundle (extension and compiler pass) plus the
     * framework services it needs.
     *
     * @param array<string, mixed> $config
     */
    private function containerWith(array $config): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->register('logger', NullLogger::class);
        $container->register('cache.app', ArrayAdapter::class);
        $container->register('my_pool', ArrayAdapter::class);
        $container->register(HttpClientInterface::class, MockHttpClient::class);

        (new IseazySecurityBundle())->build($container);
        (new IseazySecurityExtension())->load([$config], $container);

        return $container;
    }

    private function compiledProvider(ContainerBuilder $container): CapabilityProvider
    {
        $container->getDefinition(CapabilityAuthorizer::class)->setPublic(true);
        $container->compile();

        $provider = (new \ReflectionProperty(CapabilityAuthorizer::class, 'capabilityProvider'))
            ->getValue($container->get(CapabilityAuthorizer::class));
        $this->assertInstanceOf(CapabilityProvider::class, $provider);

        return $provider;
    }

    private function compiledInvalidator(ContainerBuilder $container): CapabilityCacheInvalidator
    {
        $container->getAlias(CapabilityCacheInvalidator::class)->setPublic(true);
        $container->compile();

        return $container->get(CapabilityCacheInvalidator::class);
    }

    private function innerOf(CachedCapabilityProvider $provider): CapabilityProvider
    {
        return (new \ReflectionProperty(CachedCapabilityProvider::class, 'inner'))->getValue($provider);
    }

    private function tokenOf(mixed $user): TokenInterface
    {
        $token = $this->createStub(TokenInterface::class);
        $token->method('getUser')->willReturn($user);

        return $token;
    }
}
