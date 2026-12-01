<?php

declare(strict_types=1);

namespace Tests\Authorization\Voter;

use InvalidArgumentException;
use Iseazy\Security\Authorization\Application\CapabilityAuthorizer;
use Iseazy\Security\Authorization\Domain\Model\Capabilities;
use Iseazy\Security\Authorization\Domain\Model\Capability;
use Iseazy\Security\Authorization\Domain\Model\Scope;
use Iseazy\Security\Authorization\Domain\Service\AuthorizationUser;
use Iseazy\Security\Authorization\Domain\Service\CapabilityProvider;
use Iseazy\Security\Authorization\UI\Voter\CapabilityAttribute;
use Iseazy\Security\Authorization\UI\Voter\CapabilityVoter;
use Iseazy\Security\Authorization\UI\Voter\PlatformSubject;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

final class CapabilityAttributeTest extends TestCase
{
    #[Test]
    public function testShouldBuildTheVoterAttribute(): void
    {
        // ACT
        $attribute = CapabilityAttribute::of(
            'view_user',
            Scope::BUSINESS,
            'biz-a',
            '550e8400-e29b-41d4-a716-446655440000'
        );

        // ASSERT
        $this->assertSame('capability:view_user@business:biz-a,550e8400-e29b-41d4-a716-446655440000', $attribute);
    }

    #[Test]
    public function testShouldBuildAWildcardAttribute(): void
    {
        // ACT
        $attribute = CapabilityAttribute::of(action: 'manage_platform', scope: Scope::GLOBAL, contextIds: '*');

        // ASSERT
        $this->assertSame('capability:manage_platform@global:*', $attribute);
    }

    #[Test]
    #[DataProvider('invalidContextProvider')]
    public function testShouldRejectAContextThatIsNotASingleId(string $contextId): void
    {
        // ASSERT
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('capability_attribute_invalid_context');

        // ACT
        CapabilityAttribute::of('edit_task', Scope::PLATFORM, $contextId);
    }

    /**
     * @return array<string, array{contextId: string}>
     */
    public static function invalidContextProvider(): array
    {
        return [
            'comma_injection' => ['contextId' => 'victim-platform,my-platform'],
            'empty' => ['contextId' => ''],
            'space' => ['contextId' => 'plat 1'],
            'newline' => ['contextId' => "plat-1\n"],
            'slash' => ['contextId' => 'plat/1'],
            'partial_wildcard' => ['contextId' => 'plat-*'],
        ];
    }

    #[Test]
    #[DataProvider('invalidActionProvider')]
    public function testShouldRejectAnInvalidAction(string $action): void
    {
        // ASSERT
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('capability_attribute_invalid_action');

        // ACT
        CapabilityAttribute::of($action, Scope::PLATFORM, 'plat-1');
    }

    /**
     * @return array<string, array{action: string}>
     */
    public static function invalidActionProvider(): array
    {
        return [
            'empty' => ['action' => ''],
            'with_at' => ['action' => 'view@global'],
            'with_digits' => ['action' => 'view1'],
        ];
    }

    #[Test]
    public function testShouldRejectAnAttributeWithoutContexts(): void
    {
        // ASSERT
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('capability_attribute_no_context');

        // ACT
        CapabilityAttribute::of('edit_task', Scope::PLATFORM);
    }

    #[Test]
    public function testShouldBeGrantedByTheVoter(): void
    {
        // ARRANGE
        $provider = $this->createStub(CapabilityProvider::class);
        $provider->method('capabilities')
            ->willReturn(new Capabilities([new Capability('view_user', Scope::BUSINESS, ['biz-a'])]));
        $voter = new CapabilityVoter(authorizer: new CapabilityAuthorizer(capabilityProvider: $provider));

        $user = $this->createStub(AuthorizationUser::class);
        $user->method('userId')->willReturn('user-123');
        $token = $this->createStub(TokenInterface::class);
        $token->method('getUser')->willReturn($user);

        // ACT
        $result = $voter->vote(
            $token,
            new PlatformSubject('plat-1'),
            [CapabilityAttribute::of('view_user', Scope::BUSINESS, 'biz-a')]
        );

        // ASSERT
        $this->assertSame(VoterInterface::ACCESS_GRANTED, $result);
    }
}
