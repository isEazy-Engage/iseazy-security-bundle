<?php

declare(strict_types=1);

namespace Iseazy\Security\Listener;

use Psr\Log\LoggerInterface;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Exception\BadRequestException;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\Uid\Uuid;

final readonly class GlobalAuthorizationListener
{
    private const FIREWALL_CONTEXT_PREFIX = 'security.firewall.map.context.';

    /**
     * @param string $firewallName Firewall protected by this listener (iseazy_security.firewall)
     */
    public function __construct(
        private Security $security,
        private LoggerInterface $logger,
        private string $firewallName = 'api',
    ) {
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();
        $firewallContext = $request->attributes->get('_firewall_context');

        if ($firewallContext !== null && $firewallContext !== self::FIREWALL_CONTEXT_PREFIX . $this->firewallName) {
            return;
        }

        $platformId = $request->query->get('platformId') ?? $request->query->get('platformUid');
        if ($platformId !== null) {
            $this->assertValidUuid($platformId, $request->getRequestUri());
        }

        $user = $this->security->getUser();
        if ($user === null) {
            $this->logger->warning('Unauthenticated access attempt', [
                'uri' => $request->getRequestUri(),
                'method' => $request->getMethod(),
                'ip' => $request->getClientIp(),
                'firewall' => $firewallContext,
            ]);
            throw new AccessDeniedHttpException('user_not_authenticated');
        }

        $this->logger->debug('Global authorization check passed', [
            'user' => $user->getUserIdentifier(),
            'platform_id' => $platformId,
            'uri' => $request->getRequestUri(),
        ]);
    }

    private function assertValidUuid(string $uuid, string $requestUri): void
    {
        // Uuid::isValid() only accepts the canonical RFC 4122 string. Uuid::fromString() is too lax
        // here: it also accepts any 16-byte string as a binary UUID (e.g. "not-a-valid-uuid").
        if (!Uuid::isValid($uuid)) {
            $this->logger->warning('Invalid UUID provided in request', [
                'uri' => $requestUri,
                'uuid' => $uuid,
            ]);
            throw new BadRequestException('invalid_uuid');
        }
    }
}
