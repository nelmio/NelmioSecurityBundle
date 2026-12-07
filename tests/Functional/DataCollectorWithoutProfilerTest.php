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

namespace Nelmio\SecurityBundle\Tests\Functional;

use Nelmio\SecurityBundle\Tests\App\AppKernel;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\HttpKernel\KernelInterface;

final class DataCollectorWithoutProfilerTest extends KernelTestCase
{
    public function testTheDataCollectorIsRemovedWithoutTheProfiler(): void
    {
        self::bootKernel();

        $this->assertFalse(self::getContainer()->has('profiler'));
        $this->assertFalse(self::getContainer()->has('nelmio_security.data_collector'));
    }

    /**
     * @param array<mixed> $options
     */
    protected static function createKernel(array $options = []): KernelInterface
    {
        return new AppKernel();
    }
}
