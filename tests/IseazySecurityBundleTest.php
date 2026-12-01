<?php

declare(strict_types=1);

namespace Tests;

use Iseazy\Security\Authorization\Application\CapabilityAuthorizer;
use Iseazy\Security\Authorization\Domain\Service\AuthorizationUser;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;
use Iseazy\Security\Authorization\UI\Voter\CapabilityVoter;
use Iseazy\Security\DependencyInjection\IseazySecurityExtension;
use Iseazy\Security\IseazySecurityBundle;
use Iseazy\Security\Listener\GlobalAuthorizationListener;
use Iseazy\Security\Security\JwtAuthenticator;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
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
    public function testShouldRegisterTheCapabilityAuthorizerAndWireItIntoTheVoter(): void
    {
        // ARRANGE — consumer without CapabilityProvider (e.g. content, supervisor)
        $container = $this->containerWith(config: ['authorization' => ['enabled' => true]]);

        // ASSERT — wiring before compilation
        $this->assertTrue($container->hasDefinition(CapabilityAuthorizer::class));
        $this->assertArrayHasKey(CapabilityVoter::class, $container->findTaggedServiceIds('security.voter'));
        $authorizerArgument = $container->getDefinition(CapabilityVoter::class)->getArgument('$authorizer');
        $this->assertInstanceOf(Reference::class, $authorizerArgument);
        $this->assertSame(CapabilityAuthorizer::class, (string) $authorizerArgument);

        // ACT — compiled container: no provider → deny (fail-closed)
        $container->getDefinition(CapabilityVoter::class)->setPublic(true);
        $container->getDefinition(CapabilityAuthorizer::class)->setPublic(true);
        $container->compile();

        $voter = $container->get(CapabilityVoter::class);
        $result = $voter->vote(
            $this->tokenOf($this->createStub(AuthorizationUser::class)),
            null,
            ['capability:view_user@platform:plat-1']
        );

        // ASSERT
        $this->assertInstanceOf(CapabilityAuthorizer::class, $container->get(CapabilityAuthorizer::class));
        $this->assertSame(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testShouldInjectTheConsumerProviderIntoTheAuthorizer(): void
    {
        // ARRANGE — producer registering its own CapabilityProvider (e.g. platform)
        $container = $this->containerWith(config: ['authorization' => ['enabled' => true]]);
        $container->register(CapabilityProvider::class, StubCapabilityProvider::class);
        $container->getDefinition(CapabilityAuthorizer::class)->setPublic(true);

        // ACT
        $container->compile();

        // ASSERT
        $authorizerProvider = (new \ReflectionProperty(CapabilityAuthorizer::class, 'capabilityProvider'))
            ->getValue($container->get(CapabilityAuthorizer::class));
        $this->assertInstanceOf(StubCapabilityProvider::class, $authorizerProvider);
    }

    #[Test]
    public function testShouldRejectTheRemovedVoterEnabledOption(): void
    {
        // ASSERT
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('voter_enabled');

        // ACT
        $this->containerWith(config: ['authorization' => ['enabled' => true, 'voter_enabled' => false]]);
    }

    #[Test]
    public function testShouldRequireAllowedClientsWhenJwtIsEnabled(): void
    {
        // ASSERT
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('allowed_clients');

        // ACT
        $this->containerWith(config: ['jwt' => ['enabled' => true, 'user_class' => \stdClass::class]]);
    }

    #[Test]
    public function testShouldPassTheAllowedClientsToTheJwtAuthenticator(): void
    {
        // ACT
        $container = $this->containerWith(config: ['jwt' => [
            'enabled' => true,
            'user_class' => \stdClass::class,
            'allowed_clients' => ['engage-front', 'engage-backoffice'],
        ]]);

        // ASSERT
        $this->assertSame(
            ['engage-front', 'engage-backoffice'],
            $container->getDefinition(JwtAuthenticator::class)->getArgument('$allowedClients')
        );
    }

    #[Test]
    public function testShouldPassTheConfiguredFirewallToTheGlobalListener(): void
    {
        // ACT
        $default = $this->containerWith(config: ['api_key' => ['enabled' => true]]);
        $custom = $this->containerWith(config: ['firewall' => 'main_api', 'api_key' => ['enabled' => true]]);

        // ASSERT
        $this->assertSame(
            'api',
            $default->getDefinition(GlobalAuthorizationListener::class)->getArgument('$firewallName')
        );
        $this->assertSame(
            'main_api',
            $custom->getDefinition(GlobalAuthorizationListener::class)->getArgument('$firewallName')
        );
    }

    /**
     * @param array<string, mixed> $config
     */
    private function containerWith(array $config): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->register('logger', NullLogger::class);
        (new IseazySecurityExtension())->load([$config], $container);

        return $container;
    }

    private function tokenOf(mixed $user): TokenInterface
    {
        $token = $this->createStub(TokenInterface::class);
        $token->method('getUser')->willReturn($user);

        return $token;
    }
}
