<?php

declare(strict_types=1);

namespace Tests\Security;

use Firebase\JWT\JWT;
use Iseazy\Security\Security\JwtAuthenticator;
use Iseazy\Security\Security\JwtUserFactoryInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

class JwtAuthenticatorTest extends TestCase
{
    private const ALLOWED_CLIENT = 'engage-front';
    private const KEY_ID = 'test-key';

    /** @var array{private: string, jwks: array<string, mixed>}|null */
    private static ?array $keyPair = null;

    private function createAuthenticator(
        string $idamUri = 'http://fake-keycloak.test',
        string $issuerUri = 'http://fake-keycloak.test',
        ?string $userFactoryClass = null,
        ?CacheInterface $cache = null,
        ?HttpClientInterface $httpClient = null,
        array $allowedClients = [self::ALLOWED_CLIENT]
    ): JwtAuthenticator {
        $userFactory = $userFactoryClass ?? $this->dummyUserFactory()::class;

        return new JwtAuthenticator(
            idamUri: $idamUri,
            expectedIssuerUri: $issuerUri,
            userFactory: $userFactory,
            cache: $cache ?? $this->createStub(CacheInterface::class),
            httpClient: $httpClient ?? $this->createStub(HttpClientInterface::class),
            logger: new NullLogger(),
            allowedClients: $allowedClients,
        );
    }

    /**
     * Access token as Keycloak issues it for the allowed client, with $overrides applied
     * (a null value removes the claim). Signed with a key pair generated for the test run.
     *
     * @param array<string, mixed> $overrides
     */
    protected function generateMockToken(array $overrides = []): string
    {
        $payload = array_merge([
            'sub' => 'f:realm:c34fc026-c263-4a9e-ad0d-98c6d67bf769',
            'iss' => 'http://fake-keycloak.test/realms/IsEazy',
            'typ' => 'Bearer',
            'azp' => self::ALLOWED_CLIENT,
            'aud' => 'account',
            'exp' => time() + 3600,
            'iat' => time(),
            'preferred_username' => 'testuser',
            'platform_id' => '3b594402-bda5-4f77-96d4-75f1a964bcbe',
        ], $overrides);
        $payload = array_filter($payload, static fn($value) => $value !== null);

        return JWT::encode($payload, self::keyPair()['private'], 'RS256', self::KEY_ID);
    }

    /**
     * @return array{private: string, jwks: array<string, mixed>}
     */
    private static function keyPair(): array
    {
        if (self::$keyPair === null) {
            $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
            openssl_pkey_export($key, $privateKey);
            $rsa = openssl_pkey_get_details($key)['rsa'];
            $base64Url = static fn(string $bytes): string => rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');

            self::$keyPair = [
                'private' => $privateKey,
                'jwks' => ['keys' => [[
                    'kty' => 'RSA',
                    'use' => 'sig',
                    'alg' => 'RS256',
                    'kid' => self::KEY_ID,
                    'n' => $base64Url($rsa['n']),
                    'e' => $base64Url($rsa['e']),
                ]]],
            ];
        }

        return self::$keyPair;
    }

    /**
     * Authenticator whose JWKS is the test key pair (no HTTP call).
     *
     * @param string[] $allowedClients
     */
    private function authenticatorWithTestJwks(
        string $userFactoryClass,
        array $allowedClients = [self::ALLOWED_CLIENT]
    ): JwtAuthenticator {
        $authenticator = $this->getMockBuilder(JwtAuthenticator::class)
            ->setConstructorArgs([
                'http://fake-keycloak.test',
                'http://fake-keycloak.test',
                $userFactoryClass,
                $this->createStub(CacheInterface::class),
                $this->createStub(HttpClientInterface::class),
                new NullLogger(),
                $allowedClients,
            ])
            ->onlyMethods(['fetchJwks'])
            ->getMock();
        $authenticator->method('fetchJwks')->willReturn(self::keyPair()['jwks']);

        return $authenticator;
    }

    private function bearerRequest(string $token): Request
    {
        $request = new Request();
        $request->headers->set('Authorization', 'Bearer ' . $token);

        return $request;
    }

    #[Test]
    public function testSupportsReturnsFalseWhenNoAuthorizationHeader(): void
    {
        $authenticator = $this->createAuthenticator();
        $this->assertFalse($authenticator->supports(new Request()));
    }

    #[Test]
    public function testSupportsReturnsTrueWhenAuthorizationHeaderPresent(): void
    {
        $authenticator = $this->createAuthenticator();
        $request = new Request(server: ['HTTP_AUTHORIZATION' => 'Bearer some.jwt.token']);
        $this->assertTrue($authenticator->supports($request));
    }

    #[Test]
    public function testAuthenticateThrowsExceptionWhenHeaderMalformed(): void
    {
        $authenticator = $this->createAuthenticator();
        $request = new Request();
        $request->headers->set('Authorization', 'Bearer');

        $this->expectException(AuthenticationException::class);
        $authenticator->authenticate($request);
    }

    #[Test]
    public function testAuthenticateThrowsExceptionWhenTokenInvalid(): void
    {
        $authenticator = $this->createAuthenticator(idamUri: 'http://idam', issuerUri: 'http://issuer');
        $request = new Request();
        $request->headers->set('Authorization', 'Bearer invalidtoken');

        $this->expectException(AuthenticationException::class);
        $authenticator->authenticate($request);
    }

    #[Test]
    public function testAuthenticateWithValidToken(): void
    {
        // ARRANGE
        $user = $this->createStub(UserInterface::class);
        $authenticator = $this->authenticatorWithTestJwks($this->dummyUserFactory($user)::class);

        // ACT
        $passport = $authenticator->authenticate($this->bearerRequest($this->generateMockToken()));

        // ASSERT
        $this->assertInstanceOf(SelfValidatingPassport::class, $passport);
        $this->assertSame($user, $passport->getUser());
    }

    #[Test]
    public function testShouldAcceptATokenWhoseAudienceIsAnAllowedClient(): void
    {
        // ARRANGE — requested by another client, but with this API as audience
        $user = $this->createStub(UserInterface::class);
        $authenticator = $this->authenticatorWithTestJwks($this->dummyUserFactory($user)::class);
        $token = $this->generateMockToken(['azp' => 'other-client', 'aud' => ['account', self::ALLOWED_CLIENT]]);

        // ACT
        $passport = $authenticator->authenticate($this->bearerRequest($token));

        // ASSERT
        $this->assertSame($user, $passport->getUser());
    }

    /**
     * @param array<string, mixed> $overrides
     */
    #[Test]
    #[DataProvider('rejectedClaimsProvider')]
    public function testShouldRejectAValidlySignedTokenWithWrongClaims(array $overrides): void
    {
        // ARRANGE
        $authenticator = $this->authenticatorWithTestJwks($this->dummyUserFactory()::class);

        // ASSERT
        $this->expectException(AuthenticationException::class);

        // ACT
        $authenticator->authenticate($this->bearerRequest($this->generateMockToken($overrides)));
    }

    /**
     * @return array<string, array{overrides: array<string, mixed>}>
     */
    public static function rejectedClaimsProvider(): array
    {
        return [
            'another_client_of_the_realm' => ['overrides' => ['azp' => 'other-client', 'aud' => 'account']],
            'no_azp_nor_aud' => ['overrides' => ['azp' => null, 'aud' => null]],
            'id_token' => ['overrides' => ['typ' => 'ID']],
            'refresh_token' => ['overrides' => ['typ' => 'Refresh']],
            'no_type' => ['overrides' => ['typ' => null]],
            'another_issuer' => ['overrides' => ['iss' => 'http://fake-keycloak.test/realms/Other']],
            'no_issuer' => ['overrides' => ['iss' => null]],
            'expired' => ['overrides' => ['exp' => time() - 60]],
        ];
    }

    /**
     * @param array<mixed> $allowedClients
     */
    #[Test]
    #[DataProvider('invalidAllowedClientsProvider')]
    public function testConstructorThrowsWithoutValidAllowedClients(array $allowedClients): void
    {
        // ASSERT
        $this->expectException(\LogicException::class);

        // ACT
        $this->createAuthenticator(allowedClients: $allowedClients);
    }

    /**
     * @return array<string, array{allowedClients: array<mixed>}>
     */
    public static function invalidAllowedClientsProvider(): array
    {
        return [
            'empty' => ['allowedClients' => []],
            'empty_client' => ['allowedClients' => ['engage-front', '']],
            'not_a_string' => ['allowedClients' => [42]],
        ];
    }

    #[Test]
    public function testAuthenticateThrowsExceptionWhenTokenIsEmptyAfterBearer(): void
    {
        $authenticator = $this->createAuthenticator();
        $request = new Request();
        $request->headers->set('Authorization', 'Bearer ');

        $this->expectException(AuthenticationException::class);
        $authenticator->authenticate($request);
    }

    #[Test]
    public function testOnAuthenticationFailureReturnsUnauthorizedJsonResponse(): void
    {
        $authenticator = $this->createAuthenticator();
        $response = $authenticator->onAuthenticationFailure(
            new Request(),
            new AuthenticationException('Invalid JWT Token')
        );

        $this->assertInstanceOf(\Symfony\Component\HttpFoundation\JsonResponse::class, $response);
        $this->assertSame(401, $response->getStatusCode());
    }

    #[Test]
    public function testStartReturnsAuthenticationRequiredResponse(): void
    {
        $authenticator = $this->createAuthenticator();
        $response = $authenticator->start(new Request());

        $this->assertInstanceOf(\Symfony\Component\HttpFoundation\JsonResponse::class, $response);
        $this->assertSame(401, $response->getStatusCode());
        $decoded = json_decode($response->getContent(), true);
        $this->assertSame('Authentication Required', $decoded['message']);
    }

    #[Test]
    public function testConstructorThrowsWhenUserFactoryDoesNotImplementInterface(): void
    {
        $this->expectException(\LogicException::class);

        new JwtAuthenticator(
            idamUri: 'http://idam',
            expectedIssuerUri: 'http://idam',
            userFactory: \stdClass::class,
            cache: $this->createStub(CacheInterface::class),
            httpClient: $this->createStub(HttpClientInterface::class),
            logger: new NullLogger(),
            allowedClients: [self::ALLOWED_CLIENT],
        );
    }

    private function dummyUserFactory(?UserInterface $user = null)
    {
        if (!$user) {
            $user = new class implements UserInterface {
                public function getUserIdentifier(): string
                {
                    return '123';
                }

                public function getRoles(): array
                {
                    return ['ROLE_USER'];
                }

                public function eraseCredentials(): void
                {
                }
            };
        }

        return new class ($user) implements JwtUserFactoryInterface {
            private static $user;

            public function __construct($user)
            {
                self::$user = $user;
            }

            public static function createFromJwtPayload(array $payload): UserInterface
            {
                return self::$user;
            }

            public function userId(): string
            {
                return 'a1b2c3d4-0000-0000-0000-000000000000';
            }

            public function platformId(): string
            {
                return '3b594402-bda5-4f77-96d4-75f1a964bcbe';
            }

            public function getRoles(): array
            {
                return self::$user->getRoles();
            }

            public function eraseCredentials(): void
            {
            }

            public function getUserIdentifier(): string
            {
                return self::$user->getUserIdentifier();
            }
        };
    }
}
