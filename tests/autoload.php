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

use Nelmio\SecurityBundle\Tests\App\AppKernel;
use Symfony\Component\ErrorHandler\ErrorHandler;
use Symfony\Component\Filesystem\Filesystem;

require_once __DIR__.'/../vendor/autoload.php';

ErrorHandler::register(null, false);

// The container of the test kernel is compiled again for each run, from the code of this checkout.
// A test run in a separate process loads this file again, after the files of the container the run
// compiled: only the process that starts the run empties the directory, its children inherit the variable.
if (false === getenv('NELMIO_SECURITY_TEST_VAR_DIR_EMPTIED')) {
    (new Filesystem())->remove(AppKernel::getVarDir());
    putenv('NELMIO_SECURITY_TEST_VAR_DIR_EMPTIED=1');
}
