<?php

declare(strict_types=1);

namespace Tests\Security;

use Iseazy\Security\Security\ApiKeyAuthenticator;
use Iseazy\Security\Security\ApiKeyUserFactoryInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

class ApiKeyAuthenticatorTest extends TestCase
{
    private const API_KEY = 'test_api_key';

    private ApiKeyUserFactoryInterface $userFactory;
    private ApiKeyAuthenticator $authenticator;

    protected function setUp(): void
    {
        $this->userFactory = $this->createStub(ApiKeyUserFactoryInterface::class);
        $this->authenticator = new ApiKeyAuthenticator(self::API_KEY, $this->userFactory::class, new NullLogger());
    }

    #[Test]
    public function testSupportsWithApiKeyHeader(): void
    {
        $request = new Request([], [], [], [], [], ['HTTP_X_API_KEY' => self::API_KEY]);
        $this->assertTrue($this->authenticator->supports($request));
    }

    #[Test]
    public function testSupportsWithoutApiKeyHeader(): void
    {
        $request = new Request();
        $this->assertFalse($this->authenticator->supports($request));
    }

    #[Test]
    public function testAuthenticateWithValidApiKey(): void
    {
        $request = new Request([], [], [], [], [], ['HTTP_X_API_KEY' => self::API_KEY]);
        $user = $this->createStub(UserInterface::class);

        $passport = $this->authenticator->authenticate($request);
        $passport->addBadge(new UserBadge('api_key_user', fn() => $user));
        $this->assertInstanceOf(SelfValidatingPassport::class, $passport);
    }

    #[Test]
    public function testAuthenticateWithInvalidApiKeyThrowsException(): void
    {
        $request = new Request([], [], [], [], [], ['HTTP_X_API_KEY' => 'invalid_key']);
        $this->expectException(AuthenticationException::class);
        $this->authenticator->authenticate($request);
    }

    #[Test]
    public function testAuthenticateWithoutApiKeyThrowsException(): void
    {
        $request = new Request();
        $this->expectException(AuthenticationException::class);
        $this->authenticator->authenticate($request);
    }

    #[Test]
    public function testShouldRejectAnEmptyApiKeyHeader(): void
    {
        // ARRANGE
        $request = new Request([], [], [], [], [], ['HTTP_X_API_KEY' => '']);

        // ASSERT
        $this->expectException(AuthenticationException::class);

        // ACT
        $this->authenticator->authenticate($request);
    }

    #[Test]
    public function testShouldRejectEveryKeyWhenTheConfiguredApiKeyIsEmpty(): void
    {
        // ARRANGE — API_KEY defined but empty: an empty header must not match it
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('error')
            ->with('API Key authentication attempted but API_KEY is not configured', $this->anything());
        $authenticator = new ApiKeyAuthenticator(
            apiKey: '',
            userFactory: $this->userFactory::class,
            logger: $logger,
        );
        $request = new Request([], [], [], [], [], ['HTTP_X_API_KEY' => '']);

        // ASSERT
        $this->expectException(AuthenticationException::class);

        // ACT
        $authenticator->authenticate($request);
    }

    #[Test]
    public function testShouldRejectAKeyThatOnlySharesAPrefixWithTheConfiguredOne(): void
    {
        // ARRANGE
        $request = new Request([], [], [], [], [], ['HTTP_X_API_KEY' => self::API_KEY . 'x']);

        // ASSERT
        $this->expectException(AuthenticationException::class);

        // ACT
        $this->authenticator->authenticate($request);
    }

    /**
     * @param string $sentKey Key sent by the calling microservice
     */
    #[Test]
    #[DataProvider('keysAcceptedDuringARotationProvider')]
    public function testShouldAcceptBothKeysDuringARotation(string $sentKey): void
    {
        // ARRANGE — API_KEY=old, API_KEY_ALTERNATIVE=new: callers may send either
        $authenticator = new ApiKeyAuthenticator(
            apiKey: 'old-key',
            userFactory: $this->userFactory::class,
            logger: new NullLogger(),
            alternativeApiKey: 'new-key',
        );
        $request = new Request([], [], [], [], [], ['HTTP_X_API_KEY' => $sentKey]);

        // ACT
        $passport = $authenticator->authenticate($request);

        // ASSERT
        $this->assertInstanceOf(SelfValidatingPassport::class, $passport);
    }

    /**
     * @return array<string, array{sentKey: string}>
     */
    public static function keysAcceptedDuringARotationProvider(): array
    {
        return ['current' => ['sentKey' => 'old-key'], 'alternative' => ['sentKey' => 'new-key']];
    }

    /**
     * @param string|null $alternativeApiKey
     */
    #[Test]
    #[DataProvider('keysRejectedWithAnAlternativeProvider')]
    public function testShouldRejectAnyOtherKeyWithAnAlternativeKey(?string $alternativeApiKey, string $sentKey): void
    {
        // ARRANGE
        $authenticator = new ApiKeyAuthenticator(
            apiKey: 'old-key',
            userFactory: $this->userFactory::class,
            logger: new NullLogger(),
            alternativeApiKey: $alternativeApiKey,
        );
        $request = new Request([], [], [], [], [], ['HTTP_X_API_KEY' => $sentKey]);

        // ASSERT
        $this->expectException(AuthenticationException::class);

        // ACT
        $authenticator->authenticate($request);
    }

    /**
     * @return array<string, array{alternativeApiKey: string|null, sentKey: string}>
     */
    public static function keysRejectedWithAnAlternativeProvider(): array
    {
        return [
            'another_key' => ['alternativeApiKey' => 'new-key', 'sentKey' => 'other-key'],
            'empty_alternative_and_empty_header' => ['alternativeApiKey' => '', 'sentKey' => ''],
            'no_alternative' => ['alternativeApiKey' => null, 'sentKey' => 'new-key'],
        ];
    }

    #[Test]
    public function testShouldRejectTheAlternativeKeyWhenApiKeyIsNotConfigured(): void
    {
        // ARRANGE — a misconfigured service: only the alternative set
        $authenticator = new ApiKeyAuthenticator(
            apiKey: '',
            userFactory: $this->userFactory::class,
            logger: new NullLogger(),
            alternativeApiKey: 'new-key',
        );
        $request = new Request([], [], [], [], [], ['HTTP_X_API_KEY' => 'new-key']);

        // ASSERT
        $this->expectException(AuthenticationException::class);

        // ACT
        $authenticator->authenticate($request);
    }

    #[Test]
    public function testOnAuthenticationFailureReturnsJsonResponse(): void
    {
        $request = new Request();
        $exception = new AuthenticationException('Invalid API Key');
        $response = $this->authenticator->onAuthenticationFailure($request, $exception);

        $this->assertInstanceOf(JsonResponse::class, $response);
        $this->assertEquals(401, $response->getStatusCode());
        $this->assertStringContainsString('Unauthorized', $response->getContent());
    }

    #[Test]
    public function testOnAuthenticationSuccessReturnsNull(): void
    {
        $request = new Request();
        $token = $this->createStub(TokenInterface::class);
        $result = $this->authenticator->onAuthenticationSuccess($request, $token, 'main');
        $this->assertNull($result);
    }

    #[Test]
    public function testConstructorThrowsWhenUserFactoryDoesNotImplementInterface(): void
    {
        $this->expectException(\LogicException::class);

        new ApiKeyAuthenticator(
            apiKey: 'test-key',
            userFactory: \stdClass::class,
            logger: new NullLogger(),
        );
    }
}
