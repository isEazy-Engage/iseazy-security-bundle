<?php

declare(strict_types=1);

namespace Iseazy\Security;

use Iseazy\Security\DependencyInjection\Compiler\CapabilityProviderPass;
use Iseazy\Security\DependencyInjection\IseazySecurityExtension;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\ExtensionInterface;
use Symfony\Component\HttpKernel\Bundle\Bundle;

class IseazySecurityBundle extends Bundle
{
    public function build(ContainerBuilder $container): void
    {
        parent::build($container);

        $container->addCompilerPass(new CapabilityProviderPass());
    }

    public function getContainerExtension(): ?ExtensionInterface
    {
        return new IseazySecurityExtension();
    }
}
