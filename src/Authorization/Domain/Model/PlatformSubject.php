<?php

declare(strict_types=1);

namespace Iseazy\Security\Authorization\Domain\Model;

use InvalidArgumentException;

/**
 * Subject that tells the CapabilityVoter on which platform a capability check is decided.
 *
 * Only needed for GLOBAL, BUSINESS and HIERARCHY attributes: a PLATFORM attribute already
 * carries its platform as context ('capability:edit_task@platform:{platformId}').
 *
 * Pass a platform id the microservice has already resolved and validated (never a raw header
 * value). For BUSINESS/HIERARCHY checks, prefer the real platform of the resource: a PLATFORM or
 * GLOBAL capability in that platform covers any business or hierarchy requested.
 * The wildcard '*', comma-separated lists and surrounding spaces are rejected.
 *
 * ```php
 * $this->denyAccessUnlessGranted(
 *     'capability:view_user@business:biz-123',
 *     new PlatformSubject($platformId),
 * );
 * ```
 */
final readonly class PlatformSubject
{
    public function __construct(public string $platformId)
    {
        if ($platformId === '') {
            throw new InvalidArgumentException('platform_subject_empty_platform_id');
        }

        if ($platformId === '*' || str_contains($platformId, ',') || trim($platformId) !== $platformId) {
            throw new InvalidArgumentException('platform_subject_invalid_platform_id');
        }
    }
}
