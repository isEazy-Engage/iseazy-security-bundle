<?php

declare(strict_types=1);

namespace Iseazy\Security\Authorization\UI\Voter;

use InvalidArgumentException;

/**
 * Subject that tells the CapabilityVoter on which platform a capability check is decided.
 *
 * It is the input of the Symfony Security adapter (the subject of isGranted() /
 * denyAccessUnlessGranted()); outside the voter, call CapabilityAuthorizer with the platform id.
 *
 * Only needed for GLOBAL, BUSINESS and HIERARCHY attributes: a PLATFORM attribute already
 * carries its platform as context ('capability:edit_task@platform:{platformId}').
 *
 * The platform MUST be the one the checked contexts belong to: for BUSINESS/HIERARCHY, the
 * platform of that business or hierarchy (of the record), never just the platform of the request.
 * The check is decided with the capabilities the user has in this platform, and a wildcard
 * capability among them ('x@global:*', 'x@platform:*', 'x@business:*') matches any context:
 * with the wrong platform, a wildcard the user holds in A would grant a business of B.
 *
 * Pass a platform id already resolved and validated (never a raw header value). The wildcard
 * '*', comma-separated lists and surrounding spaces are rejected.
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
