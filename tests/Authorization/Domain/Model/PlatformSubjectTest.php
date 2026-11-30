<?php

declare(strict_types=1);

namespace Tests\Authorization\Domain\Model;

use InvalidArgumentException;
use Iseazy\Security\Authorization\Domain\Model\PlatformSubject;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class PlatformSubjectTest extends TestCase
{
    #[Test]
    public function testShouldKeepThePlatformId(): void
    {
        $subject = new PlatformSubject(platformId: 'plat-B');

        $this->assertSame('plat-B', $subject->platformId);
    }

    #[Test]
    public function testShouldRejectAnEmptyPlatformId(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new PlatformSubject(platformId: '');
    }

    #[Test]
    #[DataProvider('invalidPlatformIdProvider')]
    public function testShouldRejectAWildcardOrMalformedPlatformId(string $platformId): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('platform_subject_invalid_platform_id');

        new PlatformSubject(platformId: $platformId);
    }

    /**
     * @return array<string, array{platformId: string}>
     */
    public static function invalidPlatformIdProvider(): array
    {
        return [
            'wildcard' => ['platformId' => '*'],
            'list' => ['platformId' => 'plat-A,plat-B'],
            'list_with_wildcard' => ['platformId' => 'plat-A,*'],
            'blank' => ['platformId' => '   '],
            'surrounding_spaces' => ['platformId' => ' plat-B'],
        ];
    }
}
