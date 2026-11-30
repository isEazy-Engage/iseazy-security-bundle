<?php

declare(strict_types=1);

namespace Tests\Authorization\Voter;

use Iseazy\Security\Authorization\Application\CapabilityAuthorizer;
use Iseazy\Security\Authorization\Domain\Exception\CapabilityProviderUnavailableException;
use Iseazy\Security\Authorization\Domain\Model\Capabilities;
use Iseazy\Security\Authorization\Domain\Model\Capability;
use Iseazy\Security\Authorization\Domain\Model\PlatformSubject;
use Iseazy\Security\Authorization\Domain\Model\Scope;
use Iseazy\Security\Authorization\Domain\Service\AuthorizationUser;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;
use Iseazy\Security\Authorization\Domain\Service\InternalServiceUser;
use Iseazy\Security\Authorization\UI\Voter\CapabilityVoter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * The voter is tested with a real CapabilityAuthorizer (final) over a CapabilityProvider double.
 */
final class CapabilityVoterTest extends TestCase
{
    private CapabilityProvider $capabilityProvider;
    private LoggerInterface $logger;
    private CapabilityVoter $voter;

    protected function setUp(): void
    {
        $this->capabilityProvider = $this->createStub(CapabilityProvider::class);
        $this->logger = $this->createStub(LoggerInterface::class);
        $this->voter = $this->voter(provider: $this->capabilityProvider, logger: $this->logger);
    }

    #[Test]
    public function testSupportsReturnsTrueForCapabilityAttribute(): void
    {
        $result = $this->voter->vote(
            $this->createMockToken(),
            null,
            ['capability:view_user@business:biz-a']
        );

        $this->assertNotEquals(VoterInterface::ACCESS_ABSTAIN, $result);
    }

    #[Test]
    public function testSupportsReturnsFalseForOtherAttributes(): void
    {
        $result = $this->voter->vote(
            $this->createMockToken(),
            null,
            ['ROLE_USER']
        );

        $this->assertEquals(VoterInterface::ACCESS_ABSTAIN, $result);
    }

    #[Test]
    public function testGrantsAccessWhenCapabilityMatches(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-456')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-a', 'biz-b'])]));

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            new PlatformSubject('plat-456'),
            ['capability:view_user@business:biz-a']
        );

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testDeniesAccessWhenCapabilityMissing(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-456')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-a'])]));

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, ['capability:edit_user@business:biz-a']);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testGrantsWithCoveringScope(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-456')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::GLOBAL, ['*'])]));

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, ['capability:view_user@business:biz-a']);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testDeniesWhenProviderThrowsUnavailable(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: $provider, logger: $logger);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->willThrowException(new CapabilityProviderUnavailableException('database_connection_failed'));

        $logger
            ->expects($this->once())
            ->method('warning')
            ->with('capability_authorizer_provider_unavailable', $this->anything());

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            new PlatformSubject('plat-456'),
            ['capability:view_user@business:biz-a']
        );

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testDeniesWhenProviderThrowsAnyError(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: $provider, logger: $logger);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->willThrowException(new \RuntimeException('Unexpected database error'));

        $logger
            ->expects($this->once())
            ->method('error')
            ->with('capability_authorizer_unexpected_error', $this->anything());

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            new PlatformSubject('plat-456'),
            ['capability:view_user@business:biz-a']
        );

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    /**
     * @param string[] $expectedContexts
     */
    #[Test]
    #[DataProvider('validAttributeProvider')]
    public function testParsesAttributeCorrectly(
        string $attribute,
        string $expectedAction,
        string $expectedScope,
        array $expectedContexts
    ): void {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->willReturn(new Capabilities([
                new Capability($expectedAction, Scope::from($expectedScope), $expectedContexts),
            ]));

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, [$attribute]);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_GRANTED, $result);
    }

    /**
     * @return array<string, array{
     *     attribute: string,
     *     expectedAction: string,
     *     expectedScope: string,
     *     expectedContexts: string[]
     * }>
     */
    public static function validAttributeProvider(): array
    {
        return [
            'simple_business_single_context' => [
                'attribute' => 'capability:view_user@business:biz-a',
                'expectedAction' => 'view_user',
                'expectedScope' => 'business',
                'expectedContexts' => ['biz-a'],
            ],
            'global_wildcard' => [
                'attribute' => 'capability:manage_platform@global:*',
                'expectedAction' => 'manage_platform',
                'expectedScope' => 'global',
                'expectedContexts' => ['*'],
            ],
            'platform_scope' => [
                'attribute' => 'capability:edit_task@platform:plat-123',
                'expectedAction' => 'edit_task',
                'expectedScope' => 'platform',
                'expectedContexts' => ['plat-123'],
            ],
            'hierarchy_scope' => [
                'attribute' => 'capability:view_hierarchy@hierarchy:hier-x',
                'expectedAction' => 'view_hierarchy',
                'expectedScope' => 'hierarchy',
                'expectedContexts' => ['hier-x'],
            ],
            'multiple_contexts' => [
                'attribute' => 'capability:view_user@business:biz-a,biz-b,biz-c',
                'expectedAction' => 'view_user',
                'expectedScope' => 'business',
                'expectedContexts' => ['biz-a', 'biz-b', 'biz-c'],
            ],
        ];
    }

    #[Test]
    public function testHandlesMalformedAttribute(): void
    {
        // ARRANGE
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: $this->capabilityProvider, logger: $logger);

        $attribute = 'capability:invalid-format-without-scope-and-context';
        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');

        $logger
            ->expects($this->once())
            ->method('error')
            ->with('capability_voter_malformed_attribute', ['attribute' => $attribute]);

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, [$attribute]);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    #[DataProvider('malformedAttributeProvider')]
    public function testHandlesVariousMalformedAttributes(string $attribute): void
    {
        // ARRANGE
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: $this->capabilityProvider, logger: $logger);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');

        $logger
            ->expects($this->once())
            ->method('error')
            ->with('capability_voter_malformed_attribute', ['attribute' => $attribute]);

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, [$attribute]);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    /**
     * @return array<string, array{attribute: string}>
     */
    public static function malformedAttributeProvider(): array
    {
        return [
            'missing_scope_and_context' => [
                'attribute' => 'capability:view_user',
            ],
            'missing_context' => [
                'attribute' => 'capability:view_user@business',
            ],
            'missing_action' => [
                'attribute' => 'capability:@business:biz-a',
            ],
            'empty_context' => [
                'attribute' => 'capability:view_user@business:',
            ],
            'invalid_scope' => [
                'attribute' => 'capability:view_user@invalid_scope:biz-a',
            ],
        ];
    }

    #[Test]
    public function testWorksWithMultipleContextIdsInAttribute(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-456')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-b'])]));

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            null,
            ['capability:view_user@business:biz-a,biz-b,biz-c']
        );

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testDeniesWhenUserNotAuthorizationUser(): void
    {
        // ARRANGE
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: $this->capabilityProvider, logger: $logger);

        $attribute = 'capability:view_user@business:biz-a';
        $invalidUser = $this->createStub(UserInterface::class);

        $logger
            ->expects($this->once())
            ->method('error')
            ->with('capability_voter_user_not_authorization_user', $this->callback(
                static fn(array $context): bool => $context['attribute'] === $attribute
                    && isset($context['user_class'])
            ));

        // ACT
        $result = $voter->vote($this->createMockToken($invalidUser), null, [$attribute]);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testDeniesWhenUserIsNull(): void
    {
        // ARRANGE
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: $this->capabilityProvider, logger: $logger);

        $logger
            ->expects($this->once())
            ->method('error')
            ->with('capability_voter_user_not_authorization_user', $this->callback(
                static fn(array $context): bool => $context['attribute'] === 'capability:view_user@business:biz-a'
                    && $context['user_class'] === 'null'
            ));

        // ACT
        $result = $voter->vote($this->createMockToken(null), null, ['capability:view_user@business:biz-a']);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testDeniesWhenNoCapabilityMatchesAnyContext(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-456')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-x', 'biz-y'])]));

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, ['capability:view_user@business:biz-a,biz-b']);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testGrantsWithWildcardContextInCapability(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-456')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['*'])]));

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, ['capability:view_user@business:biz-a']);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testDeniesWhenScopeDoesNotCover(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-123')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-a'])]));

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, ['capability:view_user@platform:plat-123']);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testDeniesWhenEmptyCapabilitiesCollection(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-456')
            ->willReturn(Capabilities::empty());

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, ['capability:view_user@business:biz-a']);

        // ASSERT
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testGrantsAccessWithUppercaseScopeInAttribute(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456');
        $provider->expects($this->once())
            ->method('capabilities')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-a'])]));

        // ACT — scope en mayúsculas, el regex acepta esto por el flag /i
        $result = $voter->vote(
            $this->createMockToken($user),
            null,
            ['capability:view_user@BUSINESS:biz-a']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testInternalServiceUserBypassIsLogged(): void
    {
        // ARRANGE
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('debug')
            ->with(
                'capability_voter_internal_service_granted',
                ['attribute' => 'capability:admin@global:*']
            );
        $voter = $this->voter(provider: $this->capabilityProvider, logger: $logger);

        $serviceUser = $this->createStub(InternalServiceUser::class);

        // ACT
        $voter->vote(
            $this->createMockToken($serviceUser),
            null,
            ['capability:admin@global:*']
        );
    }

    #[Test]
    public function testGrantsAccessToInternalServiceUserWithoutCheckingCapabilities(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $serviceUser = $this->createStub(InternalServiceUser::class);

        $provider
            ->expects($this->never())
            ->method('capabilities');

        // ACT
        $result = $voter->vote(
            $this->createMockToken($serviceUser),
            null,
            ['capability:view_user@business:biz-a']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testVoterConstructorWithDefaultLogger(): void
    {
        $voter = new CapabilityVoter(
            authorizer: new CapabilityAuthorizer(capabilityProvider: $this->capabilityProvider),
        );
        $this->assertInstanceOf(CapabilityVoter::class, $voter);
    }

    #[Test]
    public function testAttributePrefixConstantIsCorrect(): void
    {
        $this->assertEquals('capability:', CapabilityVoter::ATTRIBUTE_PREFIX);
    }

    // ========== Platform of the check ==========

    #[Test]
    public function testShouldUseThePlatformOfTheAttributeForPlatformScope(): void
    {
        // ARRANGE — JWT of platform A, attribute on platform B
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-A');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-B')
            ->willReturn(new Capabilities([new Capability('view_business', Scope::PLATFORM, ['plat-B'])]));

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, ['capability:view_business@platform:plat-B']);

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testShouldCheckEachPlatformContextWithItsOwnPlatform(): void
    {
        // ARRANGE — no capability in A, capability in B
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-Z');
        $askedPlatforms = [];
        $provider
            ->expects($this->exactly(2))
            ->method('capabilities')
            ->willReturnCallback(static function (
                string $userId,
                string $platformId,
            ) use (&$askedPlatforms): Capabilities {
                $askedPlatforms[] = $platformId;

                return $platformId === 'plat-B'
                    ? new Capabilities([new Capability('view_business', Scope::PLATFORM, ['plat-B'])])
                    : Capabilities::empty();
            });

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            null,
            ['capability:view_business@platform:plat-A,plat-B']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
        $this->assertSame(['plat-A', 'plat-B'], $askedPlatforms);
    }

    #[Test]
    public function testShouldCheckEachPlatformContextOnlyAgainstItself(): void
    {
        // ARRANGE — in A the user only has a capability whose context is B: must not count for A,
        // and in B the user has nothing
        $provider = $this->createStub(CapabilityProvider::class);
        $provider->method('capabilities')
            ->willReturnCallback(static fn(string $userId, string $platformId): Capabilities => $platformId === 'plat-A'
                ? new Capabilities([new Capability('view_business', Scope::PLATFORM, ['plat-B'])])
                : Capabilities::empty());
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-A');

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            null,
            ['capability:view_business@platform:plat-A,plat-B']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testShouldIgnoreThePlatformSubjectForPlatformScope(): void
    {
        // ARRANGE — the attribute platform wins over a different PlatformSubject
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-A');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-B')
            ->willReturn(Capabilities::empty());

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            new PlatformSubject('plat-C'),
            ['capability:view_business@platform:plat-B']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testShouldUseThePlatformSubjectForAPlatformWildcardAttribute(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-A');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-B')
            ->willReturn(new Capabilities([new Capability('view_business', Scope::PLATFORM, ['*'])]));

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            new PlatformSubject('plat-B'),
            ['capability:view_business@platform:*']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testShouldUseThePlatformSubjectForBusinessScope(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: $provider, logger: $logger);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-A');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-B')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-a'])]));
        $logger->expects($this->never())->method('notice');

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            new PlatformSubject('plat-B'),
            ['capability:view_user@business:biz-a']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testShouldFallBackToTheTokenPlatformAndLogWithoutPlatformSubject(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: $provider, logger: $logger);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-A');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-A')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-a'])]));
        $logger
            ->expects($this->once())
            ->method('notice')
            ->with('capability_voter_platform_from_token', ['attribute' => 'capability:view_user@business:biz-a']);

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            new \stdClass(),
            ['capability:view_user@business:biz-a']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testShouldTreatAPlatformAttributeWithAWildcardContextAsNonPerPlatform(): void
    {
        // ARRANGE — '@platform:A,*' without subject: decided on the token platform, never on '*'
        $provider = $this->createMock(CapabilityProvider::class);
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: $provider, logger: $logger);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-T');
        $provider
            ->expects($this->once())
            ->method('capabilities')
            ->with('user-123', 'plat-T')
            ->willReturn(Capabilities::empty());
        $logger
            ->expects($this->once())
            ->method('notice')
            ->with('capability_voter_platform_from_token', $this->anything());

        // ACT
        $result = $voter->vote(
            $this->createMockToken($user),
            null,
            ['capability:view_business@platform:plat-A,*']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testShouldDenyWhenTheTokenPlatformIsEmptyWithoutPlatformSubject(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $voter = $this->voter(provider: $provider);

        $user = $this->createMockAuthorizationUser(userId: 'user-123', platformId: '');
        $provider->expects($this->never())->method('capabilities');

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, ['capability:view_user@business:biz-a']);

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_DENIED, $result);
    }

    // ========== Fail-closed ==========

    #[Test]
    public function testShouldDenyWithoutProvider(): void
    {
        // ARRANGE — no CapabilityProvider registered in the consumer
        $logger = $this->createMock(LoggerInterface::class);
        $voter = $this->voter(provider: null, logger: $logger);
        $logger
            ->expects($this->once())
            ->method('warning')
            ->with('capability_authorizer_no_provider', $this->anything());

        // ACT
        $result = $voter->vote(
            $this->createMockToken($this->createMockAuthorizationUser(userId: 'user-123', platformId: 'plat-456')),
            null,
            ['capability:view_user@platform:plat-456']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_DENIED, $result);
    }

    #[Test]
    public function testShouldGrantInternalServiceUserWithoutProvider(): void
    {
        // ARRANGE
        $voter = $this->voter(provider: null);

        // ACT
        $result = $voter->vote(
            $this->createMockToken($this->createStub(InternalServiceUser::class)),
            null,
            ['capability:view_user@platform:plat-456']
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
    }

    #[Test]
    public function testShouldNotReadTheTokenRoles(): void
    {
        // ARRANGE
        $provider = $this->createStub(CapabilityProvider::class);
        $provider->method('capabilities')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::PLATFORM, ['plat-456'])]));
        $voter = $this->voter(provider: $provider);

        $user = $this->createMock(AuthorizationUser::class);
        $user->method('userId')->willReturn('user-123');
        $user->method('platformId')->willReturn('plat-456');
        $user->expects($this->never())->method('getRoles');

        // ACT
        $result = $voter->vote($this->createMockToken($user), null, ['capability:view_user@platform:plat-456']);

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
    }

    // ========== Helper Methods ==========

    private function voter(?CapabilityProvider $provider, ?LoggerInterface $logger = null): CapabilityVoter
    {
        $logger ??= $this->logger;

        return new CapabilityVoter(
            authorizer: new CapabilityAuthorizer(capabilityProvider: $provider, logger: $logger),
            logger: $logger,
        );
    }

    private function createMockToken(mixed $user = null): TokenInterface
    {
        $token = $this->createStub(TokenInterface::class);
        $token->method('getUser')->willReturn($user);

        return $token;
    }

    private function createMockAuthorizationUser(string $userId, string $platformId): AuthorizationUser
    {
        $user = $this->createStub(AuthorizationUser::class);
        $user->method('userId')->willReturn($userId);
        $user->method('platformId')->willReturn($platformId);
        $user->method('getRoles')->willReturn(['ROLE_USER']);

        return $user;
    }
}
