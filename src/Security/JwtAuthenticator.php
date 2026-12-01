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
    private const JWKS_CACHE_KEY = 'jwks_cache';
    private const JWKS_CACHE_TTL = 300;

    /** Keycloak marks access tokens with typ "Bearer" (ID tokens: "ID", refresh tokens: "Refresh"). */
    private const ACCESS_TOKEN_TYPE = 'Bearer';

    /**
     * @param string[] $allowedClients Keycloak clients whose access tokens this API accepts: the token
     *                                 is accepted when its "azp" (client that requested it) or one of
     *                                 its "aud" values is in this list. Never empty.
     * @param string $audience Keycloak realm name (IDAM_AUDIENCE). Despite the name, it is not the
     *                         "aud" claim: the clients are checked with $allowedClients.
     */
    public function __construct(
        private readonly string $idamUri,
        private readonly string $expectedIssuerUri,
        private readonly string $userFactory,
        private readonly CacheInterface $cache,
        private readonly HttpClientInterface $httpClient,
        private readonly LoggerInterface $logger,
        private readonly array $allowedClients,
        private readonly string $audience = 'IsEazy'
    ) {
        $invalidClients = array_filter($allowedClients, static fn($client) => !is_string($client) || $client === '');
        if ($allowedClients === [] || $invalidClients !== []) {
            throw new \LogicException('JwtAuthenticator requires a non-empty list of allowed Keycloak clients.');
        }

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
                'uri' => $request->getRequestUri(),
                'method' => $request->getMethod(),
                'ip' => $request->getClientIp(),
            ]);
            throw new CustomUserMessageAuthenticationException('Invalid JWT Token');
        }

        if (!is_array($payload) || !isset($payload['sub'])) {
            $this->logger->error('Invalid JWT payload structure', [
                'has_sub' => isset($payload['sub']),
                'payload_keys' => is_array($payload) ? array_keys($payload) : 'not_array',
                'uri' => $request->getRequestUri(),
            ]);
            throw new CustomUserMessageAuthenticationException('Invalid JWT Payload');
        }

        $this->logger->debug('JWT authentication successful', [
            'user_id' => $payload['sub'],
            'platform_id' => $payload['platform_id'] ?? null,
            'uri' => $request->getRequestUri(),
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

        // Only tokens issued for an allowed client: any client of the realm can obtain a signed token
        $clients = $this->clientsOf($decoded);
        if (array_intersect($clients, $this->allowedClients) === []) {
            $this->logger->warning('JWT client validation failed', [
                'received_clients' => $clients,
                'subject' => $decoded->sub ?? null,
            ]);
            throw new UnexpectedValueException('Token not issued for an allowed client');
        }
    }

    /**
     * Clients the token was issued for: "azp" (authorized party) and the "aud" values.
     *
     * @return string[]
     */
    private function clientsOf(\stdClass $decoded): array
    {
        $clients = [];
        if (isset($decoded->azp) && is_string($decoded->azp)) {
            $clients[] = $decoded->azp;
        }

        $audience = $decoded->aud ?? [];
        foreach (is_array($audience) ? $audience : [$audience] as $value) {
            if (is_string($value) && $value !== '') {
                $clients[] = $value;
            }
        }

        return array_values(array_unique($clients));
    }

    private function decodeAndValidate(string $token): array
    {
        $jwks = $this->fetchJwks();
        $decoded = JWT::decode($token, JWK::parseKeySet($jwks));
        $this->validateToken($decoded);
        return json_decode(json_encode($decoded), true);
    }

    protected function getIssuerCertKeycloak(): string
    {
        return $this->expectedIssuerUri . '/realms/' . $this->audience;
    }

    protected function fetchJwks(): array
    {
        return $this->cache->get(self::JWKS_CACHE_KEY, function (ItemInterface $item) {
            $item->expiresAfter(self::JWKS_CACHE_TTL);
            $url = $this->idamUri . '/realms/' . $this->audience . '/protocol/openid-connect/certs';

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
