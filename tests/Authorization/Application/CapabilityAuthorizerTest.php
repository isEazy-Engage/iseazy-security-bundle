<?php

declare(strict_types=1);

namespace Tests\Authorization\Application;

use Iseazy\Security\Authorization\Application\CapabilityAuthorizer;
use Iseazy\Security\Authorization\Domain\Exception\CapabilityProviderUnavailableException;
use Iseazy\Security\Authorization\Domain\Model\Capabilities;
use Iseazy\Security\Authorization\Domain\Model\Capability;
use Iseazy\Security\Authorization\Domain\Model\Scope;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use RuntimeException;

final class CapabilityAuthorizerTest extends TestCase
{
    private const string USER_ID = 'user-123';
    private const string PLATFORM_ID = 'plat-B';

    #[Test]
    public function testShouldGrantWhenACapabilityOfThePlatformMatchesAContext(): void
    {
        // ARRANGE
        $provider = $this->createStub(CapabilityProvider::class);
        $provider->method('capabilities')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-b'])]));
        $authorizer = new CapabilityAuthorizer(capabilityProvider: $provider);

        // ACT
        $granted = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: self::PLATFORM_ID,
            action: 'view_user',
            scope: Scope::BUSINESS,
            contextIds: ['biz-a', 'biz-b'],
        );

        // ASSERT
        $this->assertTrue($granted);
    }

    #[Test]
    public function testShouldDenyWhenNoCapabilityMatches(): void
    {
        // ARRANGE
        $provider = $this->createStub(CapabilityProvider::class);
        $provider->method('capabilities')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-x'])]));
        $authorizer = new CapabilityAuthorizer(capabilityProvider: $provider);

        // ACT
        $granted = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: self::PLATFORM_ID,
            action: 'view_user',
            scope: Scope::BUSINESS,
            contextIds: ['biz-a'],
        );

        // ASSERT
        $this->assertFalse($granted);
    }

    #[Test]
    public function testShouldAskTheProviderForTheGivenPlatformWithoutRoles(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $provider->expects($this->once())
            ->method('capabilities')
            ->willReturnCallback(function (mixed ...$arguments): Capabilities {
                $this->assertSame([self::USER_ID, self::PLATFORM_ID], $arguments);

                return Capabilities::empty();
            });
        $authorizer = new CapabilityAuthorizer(capabilityProvider: $provider);

        // ACT
        $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: self::PLATFORM_ID,
            action: 'view_business',
            scope: Scope::PLATFORM,
            contextIds: [self::PLATFORM_ID],
        );
    }

    #[Test]
    public function testShouldDenyWithoutProvider(): void
    {
        // ARRANGE
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('warning')
            ->with('capability_authorizer_no_provider', $this->anything());
        $authorizer = new CapabilityAuthorizer(capabilityProvider: null, logger: $logger);

        // ACT
        $granted = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: self::PLATFORM_ID,
            action: 'view_user',
            scope: Scope::PLATFORM,
            contextIds: [self::PLATFORM_ID],
        );

        // ASSERT
        $this->assertFalse($granted);
    }

    #[Test]
    public function testShouldDenyWithEmptyPlatformOrContexts(): void
    {
        // ARRANGE
        $provider = $this->createMock(CapabilityProvider::class);
        $provider->expects($this->never())->method('capabilities');
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->exactly(6))
            ->method('warning')
            ->with('capability_authorizer_invalid_request', $this->anything());
        $authorizer = new CapabilityAuthorizer(capabilityProvider: $provider, logger: $logger);

        // ACT
        $withoutPlatform = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: '',
            action: 'view_user',
            scope: Scope::BUSINESS,
            contextIds: ['biz-a'],
        );
        $wildcardPlatform = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: '*',
            action: 'view_user',
            scope: Scope::PLATFORM,
            contextIds: ['*'],
        );
        $platformList = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: 'plat-A,plat-B',
            action: 'view_user',
            scope: Scope::PLATFORM,
            contextIds: ['plat-A'],
        );
        $paddedPlatform = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: ' plat-B',
            action: 'view_user',
            scope: Scope::PLATFORM,
            contextIds: ['plat-B'],
        );
        $withoutUser = $authorizer->isGranted(
            userId: '',
            platformId: self::PLATFORM_ID,
            action: 'view_user',
            scope: Scope::PLATFORM,
            contextIds: [self::PLATFORM_ID],
        );
        $withoutContexts = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: self::PLATFORM_ID,
            action: 'view_user',
            scope: Scope::BUSINESS,
            contextIds: [],
        );

        // ASSERT
        $this->assertFalse($withoutPlatform);
        $this->assertFalse($wildcardPlatform);
        $this->assertFalse($platformList);
        $this->assertFalse($paddedPlatform);
        $this->assertFalse($withoutUser);
        $this->assertFalse($withoutContexts);
    }

    #[Test]
    public function testShouldDenyAndLogWhenTheProviderIsUnavailable(): void
    {
        // ARRANGE
        $provider = $this->createStub(CapabilityProvider::class);
        $provider->method('capabilities')
            ->willThrowException(new CapabilityProviderUnavailableException('legacy_down'));
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('warning')
            ->with('capability_authorizer_provider_unavailable', [
                'user_id' => self::USER_ID,
                'platform_id' => self::PLATFORM_ID,
                'action' => 'view_user',
                'scope' => 'business',
                'context_ids' => ['biz-a'],
                'exception' => 'legacy_down',
            ]);
        $authorizer = new CapabilityAuthorizer(capabilityProvider: $provider, logger: $logger);

        // ACT
        $granted = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: self::PLATFORM_ID,
            action: 'view_user',
            scope: Scope::BUSINESS,
            contextIds: ['biz-a'],
        );

        // ASSERT
        $this->assertFalse($granted);
    }

    #[Test]
    public function testShouldDenyAndLogOnAnyOtherError(): void
    {
        // ARRANGE
        $provider = $this->createStub(CapabilityProvider::class);
        $provider->method('capabilities')->willThrowException(new RuntimeException('boom'));
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('error')
            ->with('capability_authorizer_unexpected_error', $this->callback(
                static fn(array $context): bool => $context['exception_class'] === RuntimeException::class
                    && $context['exception'] === 'boom'
                    && $context['platform_id'] === self::PLATFORM_ID
            ));
        $authorizer = new CapabilityAuthorizer(capabilityProvider: $provider, logger: $logger);

        // ACT
        $granted = $authorizer->isGranted(
            userId: self::USER_ID,
            platformId: self::PLATFORM_ID,
            action: 'view_user',
            scope: Scope::BUSINESS,
            contextIds: ['biz-a'],
        );

        // ASSERT
        $this->assertFalse($granted);
    }
}
