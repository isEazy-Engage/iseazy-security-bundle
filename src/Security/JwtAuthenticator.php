<?php

declare(strict_types=1);

namespace Iseazy\Security\Security;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use UnexpectedValueException;

class JwtAuthenticator extends AbstractAuthenticator implements AuthenticationEntryPointInterface
{
    private const JWKS_CACHE_KEY_PREFIX = 'iseazy_security.jwks.';
    private const JWKS_CACHE_TTL = 300;

    /** At most one JWKS download per interval for an unknown "kid" (a key rotated in Keycloak). */
    private const JWKS_REFRESH_INTERVAL = 30;

    /** Keycloak marks access tokens with typ "Bearer" (ID tokens: "ID", refresh tokens: "Refresh"). */
    private const ACCESS_TOKEN_TYPE = 'Bearer';

    /**
     * @param string $audience Keycloak realm name (IDAM_AUDIENCE). Despite the name, it is not the
     *                         "aud" claim.
     * @param bool $allowInsecureIdamUri Allow an http IDAM_URI. Whoever can answer for that URL
     *                                   serves the keys that validate the tokens, so it is only
     *                                   meant for local environments (jwt.require_https).
     */
    public function __construct(
        private readonly string $idamUri,
        private readonly string $expectedIssuerUri,
        private readonly string $userFactory,
        private readonly CacheInterface $cache,
        private readonly HttpClientInterface $httpClient,
        private readonly LoggerInterface $logger,
        private readonly string $audience = 'IsEazy',
        private readonly bool $allowInsecureIdamUri = false
    ) {
        if (!is_subclass_of($userFactory, JwtUserFactoryInterface::class)) {
            throw new \LogicException(
                sprintf(
                    'The class "%s" must implement %s.',
                    $userFactory,
                    JwtUserFactoryInterface::class
                )
            );
        }
    }

    public function supports(Request $request): ?bool
    {
        $authHeader = $request->headers->get('Authorization');
        return $authHeader && str_starts_with($authHeader, 'Bearer ');
    }

    public function authenticate(Request $request): SelfValidatingPassport
    {
        $token = substr($request->headers->get('Authorization'), 7);

        try {
            $payload = $this->decodeAndValidate($token);
        } catch (\Throwable $e) {
            $this->logger->warning('JWT authentication failed', [
                'error' => $e->getMessage(),
                'exception_class' => get_class($e),
                'path' => $request->getPathInfo(),
                'method' => $request->getMethod(),
                'ip' => $request->getClientIp(),
            ]);
            throw new CustomUserMessageAuthenticationException('Invalid JWT Token');
        }

        if (!is_array($payload) || !isset($payload['sub'])) {
            $this->logger->error('Invalid JWT payload structure', [
                'has_sub' => isset($payload['sub']),
                'payload_keys' => is_array($payload) ? array_keys($payload) : 'not_array',
                'path' => $request->getPathInfo(),
            ]);
            throw new CustomUserMessageAuthenticationException('Invalid JWT Payload');
        }

        $this->logger->debug('JWT authentication successful', [
            'user_id' => $payload['sub'],
            'path' => $request->getPathInfo(),
            'method' => $request->getMethod(),
        ]);

        return new SelfValidatingPassport(
            new UserBadge(
                $payload['sub'] ?? '',
                fn() => $this->userFactory::createFromJwtPayload($payload)
            )
        );
    }

    public function onAuthenticationSuccess(
        Request $request,
        TokenInterface $token,
        string $firewallName
    ): ?Response {
        return null;
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): JsonResponse
    {
        return new JsonResponse(
            ['message' => $exception->getMessage(), 'code' => JsonResponse::HTTP_UNAUTHORIZED],
            JsonResponse::HTTP_UNAUTHORIZED
        );
    }

    private function validateToken(\stdClass $decoded): void
    {
        $expectedIssuer = $this->getIssuerCertKeycloak();
        $issuer = $decoded->iss ?? null;

        if ($issuer !== $expectedIssuer) {
            $this->logger->warning('JWT issuer validation failed', [
                'expected_issuer' => $expectedIssuer,
                'received_issuer' => is_scalar($issuer) ? $issuer : null,
                'subject' => $decoded->sub ?? null,
            ]);
            throw new UnexpectedValueException('Invalid issuer');
        }

        // Only access tokens: an ID token of the same realm is signed with the same key
        $type = $decoded->typ ?? null;
        if ($type !== self::ACCESS_TOKEN_TYPE) {
            $this->logger->warning('JWT is not an access token', [
                'received_type' => is_scalar($type) ? $type : null,
                'subject' => $decoded->sub ?? null,
            ]);
            throw new UnexpectedValueException('Invalid token type');
        }

        // php-jwt only checks "exp" when present: a token without it would never expire
        if (!isset($decoded->exp) || !is_numeric($decoded->exp)) {
            $this->logger->warning('JWT without expiration', ['subject' => $decoded->sub ?? null]);
            throw new UnexpectedValueException('Token without expiration');
        }
    }

    private function decodeAndValidate(string $token): array
    {
        $jwks = $this->fetchJwks();

        // A key just rotated in Keycloak: download the JWKS again (rate limited) instead of
        // rejecting every token signed with it until the cache expires
        $kid = self::kidOf($token);
        if ($kid !== null && !self::hasKey($jwks, $kid) && $this->jwksRefreshAllowed()) {
            $this->logger->info('JWKS refreshed for an unknown kid', ['kid' => $kid]);
            $this->cache->delete($this->jwksCacheKey());
            $jwks = $this->fetchJwks();
        }

        $decoded = JWT::decode($token, JWK::parseKeySet(self::signingKeys($jwks)));
        $this->validateToken($decoded);
        return json_decode(json_encode($decoded), true);
    }

    /**
     * Only signature keys: a key published for encryption ("use": "enc") must not validate tokens.
     *
     * @param array<string, mixed> $jwks
     *
     * @return array<string, mixed>
     */
    private static function signingKeys(array $jwks): array
    {
        $keys = is_array($jwks['keys'] ?? null) ? $jwks['keys'] : [];
        $jwks['keys'] = array_values(array_filter(
            $keys,
            static fn(mixed $key): bool => is_array($key) && ($key['use'] ?? 'sig') === 'sig'
        ));

        return $jwks;
    }

    /**
     * @param array<string, mixed> $jwks
     */
    private static function hasKey(array $jwks, string $kid): bool
    {
        foreach (is_array($jwks['keys'] ?? null) ? $jwks['keys'] : [] as $key) {
            if (is_array($key) && ($key['kid'] ?? null) === $kid) {
                return true;
            }
        }

        return false;
    }

    /**
     * The "kid" of the token header, read without validating anything (only to pick the key).
     */
    private static function kidOf(string $token): ?string
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }

        try {
            $header = json_decode(JWT::urlsafeB64Decode($parts[0]), true, 4, JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            return null;
        }

        return is_array($header) && is_string($header['kid'] ?? null) ? $header['kid'] : null;
    }

    private function jwksRefreshAllowed(): bool
    {
        $allowed = false;
        $this->cache->get(
            $this->jwksCacheKey() . '.refresh',
            static function (ItemInterface $item) use (&$allowed): bool {
                $item->expiresAfter(self::JWKS_REFRESH_INTERVAL);
                $allowed = true;

                return true;
            }
        );

        return $allowed;
    }

    /**
     * Namespaced by Keycloak URL and realm: two environments or realms sharing a cache pool
     * (e.g. one Redis) never read each other's keys.
     */
    private function jwksCacheKey(): string
    {
        return self::JWKS_CACHE_KEY_PREFIX . hash('sha256', $this->idamUri . '|' . $this->audience);
    }

    protected function getIssuerCertKeycloak(): string
    {
        return $this->expectedIssuerUri . '/realms/' . $this->audience;
    }

    protected function fetchJwks(): array
    {
        return $this->cache->get($this->jwksCacheKey(), function (ItemInterface $item) {
            $item->expiresAfter(self::JWKS_CACHE_TTL);
            $url = $this->idamUri . '/realms/' . $this->audience . '/protocol/openid-connect/certs';

            if (!$this->allowInsecureIdamUri && strtolower((string) parse_url($url, PHP_URL_SCHEME)) !== 'https') {
                $this->logger->error('IDAM_URI is not https: JWKS not downloaded', [
                    'url' => $url,
                    'hint' => 'Use https, or set iseazy_security.jwt.require_https: false on a private network',
                ]);
                throw new UnexpectedValueException('IDAM_URI must use https');
            }

            try {
                $response = $this->httpClient->request('GET', $url, ['timeout' => 10]);
                $jwks = json_decode($response->getContent(), true);

                if (!is_array($jwks)) {
                    throw new UnexpectedValueException('Invalid JWKS response');
                }

                $this->logger->debug('JWKS fetched successfully', [
                    'keys_count' => count($jwks['keys'] ?? []),
                ]);

                return $jwks;
            } catch (\Throwable $e) {
                $this->logger->error('Failed to fetch JWKS', [
                    'url' => $url,
                    'error' => $e->getMessage(),
                    'exception_class' => get_class($e),
                ]);
                throw new UnexpectedValueException('Unable to fetch JWKS from ' . $url, 0, $e);
            }
        });
    }

    public function start(Request $request, ?AuthenticationException $authException = null): JsonResponse
    {
        return new JsonResponse(['message' => 'Authentication Required'], 401);
    }
}
