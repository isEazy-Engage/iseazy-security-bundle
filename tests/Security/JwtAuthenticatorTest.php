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
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

class JwtAuthenticatorTest extends TestCase
{
    private const KEY_ID = 'test-key';

    /** @var array{private: string, jwks: array<string, mixed>}|null */
    private static ?array $keyPair = null;

    private function createAuthenticator(
        string $idamUri = 'http://fake-keycloak.test',
        string $issuerUri = 'http://fake-keycloak.test',
        ?string $userFactoryClass = null,
        ?CacheInterface $cache = null,
        ?HttpClientInterface $httpClient = null
    ): JwtAuthenticator {
        $userFactory = $userFactoryClass ?? $this->dummyUserFactory()::class;

        return new JwtAuthenticator(
            idamUri: $idamUri,
            expectedIssuerUri: $issuerUri,
            userFactory: $userFactory,
            cache: $cache ?? $this->createStub(CacheInterface::class),
            httpClient: $httpClient ?? $this->createStub(HttpClientInterface::class),
            logger: new NullLogger(),
        );
    }

    /**
     * Access token as Keycloak issues it, with $overrides applied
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
            'azp' => 'demo',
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
     */
    /**
     * @param array<string, mixed>|null $jwks JWKS served to the authenticator (default: the test key)
     */
    private function authenticatorWithTestJwks(string $userFactoryClass, ?array $jwks = null): JwtAuthenticator
    {
        $authenticator = $this->getMockBuilder(JwtAuthenticator::class)
            ->setConstructorArgs([
                'http://fake-keycloak.test',
                'http://fake-keycloak.test',
                $userFactoryClass,
                $this->createStub(CacheInterface::class),
                $this->createStub(HttpClientInterface::class),
                new NullLogger(),
            ])
            ->onlyMethods(['fetchJwks'])
            ->getMock();
        $authenticator->method('fetchJwks')->willReturn($jwks ?? self::keyPair()['jwks']);

        return $authenticator;
    }

    /**
     * Authenticator with a real cache and HTTP client (JWKS served by $httpClient).
     */
    private function realAuthenticator(
        string $userFactoryClass,
        MockHttpClient $httpClient,
        bool $allowInsecureIdamUri = true,
        ?ArrayAdapter $cache = null,
        string $idamUri = 'http://fake-keycloak.test',
    ): JwtAuthenticator {
        return new JwtAuthenticator(
            idamUri: $idamUri,
            expectedIssuerUri: 'http://fake-keycloak.test',
            userFactory: $userFactoryClass,
            cache: $cache ?? new ArrayAdapter(),
            httpClient: $httpClient,
            logger: new NullLogger(),
            allowInsecureIdamUri: $allowInsecureIdamUri,
        );
    }

    private function tokenWithKid(string $kid): string
    {
        return JWT::encode(
            [
                'sub' => 'user',
                'iss' => 'http://fake-keycloak.test/realms/IsEazy',
                'typ' => 'Bearer',
                'exp' => time() + 60,
            ],
            self::keyPair()['private'],
            'RS256',
            $kid
        );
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
    public function testShouldAcceptAnAccessTokenOfAnyClientOfTheRealm(): void
    {
        // ARRANGE — one Keycloak client per brand: every client of the realm is accepted
        $user = $this->createStub(UserInterface::class);
        $authenticator = $this->authenticatorWithTestJwks($this->dummyUserFactory($user)::class);
        $token = $this->generateMockToken(['azp' => 'sinlicencias', 'aud' => null]);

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
            'id_token' => ['overrides' => ['typ' => 'ID']],
            'refresh_token' => ['overrides' => ['typ' => 'Refresh']],
            'no_type' => ['overrides' => ['typ' => null]],
            'no_expiration' => ['overrides' => ['exp' => null]],
            'another_issuer' => ['overrides' => ['iss' => 'http://fake-keycloak.test/realms/Other']],
            'no_issuer' => ['overrides' => ['iss' => null]],
            'expired' => ['overrides' => ['exp' => time() - 60]],
        ];
    }

    #[Test]
    public function testShouldNotValidateTokensWithAnEncryptionKey(): void
    {
        // ARRANGE — the only key of the JWKS is published for encryption
        $jwks = self::keyPair()['jwks'];
        $jwks['keys'][0]['use'] = 'enc';
        $authenticator = $this->authenticatorWithTestJwks($this->dummyUserFactory()::class, $jwks);

        // ASSERT
        $this->expectException(AuthenticationException::class);

        // ACT
        $authenticator->authenticate($this->bearerRequest($this->generateMockToken()));
    }

    #[Test]
    public function testShouldDownloadTheJwksAgainForAKeyJustRotated(): void
    {
        // ARRANGE — the cached JWKS still has the old key; Keycloak already signs with the new one
        $user = $this->createStub(UserInterface::class);
        $oldJwks = self::keyPair()['jwks'];
        $oldJwks['keys'][0]['kid'] = 'old-key';
        $httpClient = new MockHttpClient([
            new MockResponse(json_encode($oldJwks)),
            new MockResponse(json_encode(self::keyPair()['jwks'])),
        ]);
        $authenticator = $this->realAuthenticator($this->dummyUserFactory($user)::class, $httpClient);

        // ACT
        $passport = $authenticator->authenticate($this->bearerRequest($this->generateMockToken()));

        // ASSERT
        $this->assertSame($user, $passport->getUser());
        $this->assertSame(2, $httpClient->getRequestsCount());
    }

    #[Test]
    public function testShouldNotDownloadTheJwksForEveryUnknownKid(): void
    {
        // ARRANGE — tokens with random kids must not make one request to Keycloak each
        $httpClient = new MockHttpClient(static fn(): MockResponse => new MockResponse(
            json_encode(self::keyPair()['jwks'])
        ));
        $authenticator = $this->realAuthenticator($this->dummyUserFactory()::class, $httpClient);

        // ACT
        foreach (['ghost-1', 'ghost-2', 'ghost-3'] as $kid) {
            try {
                $authenticator->authenticate($this->bearerRequest($this->tokenWithKid($kid)));
            } catch (AuthenticationException) {
            }
        }

        // ASSERT — the first download plus one refresh in the interval
        $this->assertSame(2, $httpClient->getRequestsCount());
    }

    #[Test]
    public function testShouldNotDownloadTheJwksFromAnInsecureIdamUri(): void
    {
        // ARRANGE
        $httpClient = new MockHttpClient(static fn(): MockResponse => new MockResponse(
            json_encode(self::keyPair()['jwks'])
        ));
        $authenticator = $this->realAuthenticator(
            $this->dummyUserFactory()::class,
            $httpClient,
            allowInsecureIdamUri: false,
        );

        // ACT
        try {
            $authenticator->authenticate($this->bearerRequest($this->generateMockToken()));
            $this->fail('An http IDAM_URI must not be trusted');
        } catch (AuthenticationException) {
            // ASSERT
            $this->assertSame(0, $httpClient->getRequestsCount());
        }
    }

    #[Test]
    public function testShouldKeepTheJwksOfEachKeycloakApartInASharedCache(): void
    {
        // ARRANGE — two environments sharing one cache pool
        $cache = new ArrayAdapter();
        $httpClient = new MockHttpClient(static fn(): MockResponse => new MockResponse(
            json_encode(self::keyPair()['jwks'])
        ));
        $first = $this->realAuthenticator($this->dummyUserFactory()::class, $httpClient, cache: $cache);
        $second = $this->realAuthenticator(
            $this->dummyUserFactory()::class,
            $httpClient,
            cache: $cache,
            idamUri: 'http://other-keycloak.test',
        );

        // ACT
        foreach ([$first, $second] as $authenticator) {
            try {
                $authenticator->authenticate($this->bearerRequest($this->generateMockToken()));
            } catch (AuthenticationException) {
                // the second one rejects the token (other issuer): only the downloads matter here
            }
        }

        // ASSERT — each one downloaded its own JWKS
        $this->assertSame(2, $httpClient->getRequestsCount());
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
