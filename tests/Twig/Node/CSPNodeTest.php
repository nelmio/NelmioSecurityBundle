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

namespace Nelmio\SecurityBundle\Tests\Twig\Node;

use Nelmio\SecurityBundle\Twig\Node\CSPNode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Twig\Compiler;
use Twig\Environment;
use Twig\Loader\ArrayLoader;
use Twig\Node\TextNode;

class CSPNodeTest extends TestCase
{
    #[DataProvider('provideHashes')]
    public function testTheHashIsCompiledAsAPhpString(string $directive, string $sha): void
    {
        $this->assertSame([[$directive, $sha]], $this->runCompiledNode($directive, $sha));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideHashes(): iterable
    {
        yield 'a base64 hash' => ['script-src', 'sha256-LCa0a2j/xo/5m0U8HTBBNBNCLXBkg7+g+YpeiGJm564='];
        yield 'a base64url hash' => ['style-src', 'sha384-abc_def-0123'];
        yield 'a single quote' => ['script-src', "sha256-it's"];
        yield 'a quote closing the call' => ['script-src', "x'); throw new \\LogicException('injected'); //"];
        yield 'a trailing backslash' => ['style-src', 'sha256-abc\\'];
        yield 'a double quote' => ['script-src', 'sha256-"abc"'];
        yield 'a dollar sign' => ['script-src', 'sha256-$content {$content} ${content}'];
        yield 'a line break' => ['script-src', "sha256-abc\ndef"];
    }

    public function testTheDirectiveIsCompiledAsAPhpString(): void
    {
        $directive = "script-src', 'x'); throw new \\LogicException('injected'); //";

        $this->assertSame([[$directive, 'sha256-abc']], $this->runCompiledNode($directive, 'sha256-abc'));
    }

    /**
     * Compiles the node, runs the PHP code it wrote and returns the calls made to addSha().
     *
     * @return list<array{string, string}>
     */
    private function runCompiledNode(string $directive, string $sha): array
    {
        $compiler = new Compiler(new Environment(new ArrayLoader()));
        $source = $compiler->compile(new CSPNode(new TextNode('body', 1), 1, $directive, $sha))->getSource();

        $listener = new class {
            /**
             * @var list<array{string, string}>
             */
            public array $calls = [];

            public function addSha(string $directive, string $sha): void
            {
                $this->calls[] = [$directive, $sha];
            }
        };

        $template = new class($listener) {
            public object $env;

            public function __construct(object $listener)
            {
                $this->env = new class($listener) {
                    private object $listener;

                    public function __construct(object $listener)
                    {
                        $this->listener = $listener;
                    }

                    public function getRuntime(string $class): object
                    {
                        return $this;
                    }

                    public function getListener(): object
                    {
                        return $this->listener;
                    }
                };
            }

            /**
             * @return mixed
             */
            public function run(string $source)
            {
                $closure = eval('return function () { $context = $macros = $blocks = []; '.$source.' };');
                \assert($closure instanceof \Closure);

                return $closure->call($this);
            }
        };

        $yielded = '';
        ob_start();
        try {
            $result = $template->run($source);
            if ($result instanceof \Traversable) {
                foreach ($result as $chunk) {
                    \assert(\is_string($chunk));
                    $yielded .= $chunk;
                }
            }
        } finally {
            $output = ob_get_clean().$yielded;
        }

        $this->assertSame('body', $output);

        return $listener->calls;
    }
}
