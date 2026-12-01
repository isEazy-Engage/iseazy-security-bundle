<?php

declare(strict_types=1);

namespace Iseazy\Security\Security;

use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;

final class ApiKeyAuthenticator extends AbstractAuthenticator
{
    public function __construct(
        private readonly string $apiKey,
        private readonly string $userFactory,
        private readonly LoggerInterface $logger
    ) {
        if (!is_subclass_of($userFactory, ApiKeyUserFactoryInterface::class)) {
            throw new \LogicException(
                sprintf(
                    'The class "%s" must implement %s.',
                    $userFactory,
                    ApiKeyUserFactoryInterface::class
                )
            );
        }
    }

    public function supports(Request $request): ?bool
    {
        return $request->headers->has('X-API-Key');
    }

    public function authenticate(Request $request): SelfValidatingPassport
    {
        $apiKey = (string) $request->headers->get('X-API-Key', '');

        // Fail-closed: with API_KEY empty (e.g. "API_KEY=" in a .env) an empty header would match
        if ($this->apiKey === '') {
            $this->logger->error('API Key authentication attempted but API_KEY is not configured', [
                'uri' => $request->getRequestUri(),
                'method' => $request->getMethod(),
                'ip' => $request->getClientIp(),
            ]);
            throw new CustomUserMessageAuthenticationException('Invalid API Key');
        }

        if ($apiKey === '') {
            $this->logger->warning('API Key authentication attempted without key', [
                'uri' => $request->getRequestUri(),
                'method' => $request->getMethod(),
                'ip' => $request->getClientIp(),
            ]);
            throw new CustomUserMessageAuthenticationException('No API Key provided');
        }

        // Constant-time comparison: a plain !== leaks through timing how much of the key matches
        if (!hash_equals($this->apiKey, $apiKey)) {
            $this->logger->warning('Invalid API Key provided', [
                'uri' => $request->getRequestUri(),
                'method' => $request->getMethod(),
                'ip' => $request->getClientIp(),
            ]);
            throw new CustomUserMessageAuthenticationException('Invalid API Key');
        }

        $platformId = $request->query->get('platformId') ?? $request->query->get('platformUid');

        $this->logger->debug('API Key authentication successful', [
            'platform_id' => $platformId,
            'uri' => $request->getRequestUri(),
            'method' => $request->getMethod(),
        ]);

        return new SelfValidatingPassport(
            new UserBadge(
                'api_key_user',
                fn() => $this->userFactory::createFromApiKey($apiKey, $platformId)
            )
        );
    }

    public function onAuthenticationSuccess(
        Request $request,
        TokenInterface $token,
        string $firewallName
    ): ?JsonResponse {
        return null;
    }

    public function onAuthenticationFailure(
        Request $request,
        AuthenticationException $exception
    ): ?JsonResponse {
        return new JsonResponse(
            ['message' => 'Unauthorized', 'code' => JsonResponse::HTTP_UNAUTHORIZED],
            JsonResponse::HTTP_UNAUTHORIZED
        );
    }
}
