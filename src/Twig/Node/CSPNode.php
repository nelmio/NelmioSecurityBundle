<?php

declare(strict_types=1);

/*
 * This file is part of the Nelmio SecurityBundle.
 *
 * (c) Nelmio <hello@nelm.io>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Nelmio\SecurityBundle\Twig\Node;

/*
 * This file is part of the Nelmio SecurityBundle.
 *
 * (c) Nelmio <hello@nelm.io>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

use Twig\Attribute\YieldReady;
use Twig\Compiler;
use Twig\Node\CaptureNode;
use Twig\Node\Node;

#[YieldReady]
final class CSPNode extends Node
{
    private ?string $sha;
    private string $directive;

    public function __construct(Node $body, int $lineno, string $directive, ?string $sha = null)
    {
        $body = new CaptureNode($body, $lineno);
        $body->setAttribute('raw', true);

        parent::__construct(['body' => $body], [], $lineno);
        $this->sha = $sha;
        $this->directive = $directive;
    }

    public function compile(Compiler $compiler): void
    {
        $compiler
            ->addDebugInfo($this)
            ->indent()
            ->write('$content = ')
            ->subcompile($this->getNode('body'))
            ->raw("\n")
            ->outdent()
        ;

        if (null !== $this->sha) {
            $compiler
                ->write("\$this->env->getRuntime('Nelmio\SecurityBundle\Twig\CSPRuntime')->getListener()->addSha(")
                ->string($this->directive)
                ->raw(', ')
                ->string($this->sha)
                ->raw(");\n")
            ;
        } elseif ('script-src' === $this->directive) {
            $compiler->write("\$this->env->getRuntime('Nelmio\SecurityBundle\Twig\CSPRuntime')->getListener()->addScript(\$content);\n");
        } elseif ('style-src' === $this->directive) {
            $compiler->write("\$this->env->getRuntime('Nelmio\SecurityBundle\Twig\CSPRuntime')->getListener()->addStyle(\$content);\n");
        } else {
            throw new \InvalidArgumentException(\sprintf('Unable to compile for directive "%s"', $this->directive));
        }

        $compiler->write("yield \$content;\n");
    }
}
