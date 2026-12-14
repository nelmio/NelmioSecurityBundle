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

namespace Nelmio\SecurityBundle\Tests\HeaderChange;

use Nelmio\SecurityBundle\HeaderChange\HeaderChange;
use Nelmio\SecurityBundle\HeaderChange\HeaderChanges;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

final class HeaderChangesTest extends TestCase
{
    public function testTheChangesAreKeptOnTheRequest(): void
    {
        $request = new Request();
        $this->assertNull(HeaderChanges::find($request));

        $changes = HeaderChanges::of($request);

        $this->assertSame($changes, HeaderChanges::of($request));
        $this->assertSame($changes, HeaderChanges::find($request));
        $this->assertNull(HeaderChanges::find(new Request()));
    }

    public function testTheLastChangeDecides(): void
    {
        $changes = new HeaderChanges();
        $changes->add($first = HeaderChange::frameOptions('SAMEORIGIN', 'the class'));
        $changes->add(HeaderChange::referrerPolicy('no-referrer', 'the method'));
        $changes->add($last = HeaderChange::frameOptions('ALLOW', 'the method'));

        $this->assertSame(['' => $last], $changes->decide(HeaderChange::FRAME_OPTIONS));
        $this->assertSame('Replaced by the change made by the method.', $first->getOutcome());
        $this->assertNull($last->getOutcome());
    }

    public function testTheLastChangeOfEachFeatureDecides(): void
    {
        $changes = new HeaderChanges();
        $changes->add($camera = HeaderChange::permission('camera', 'self', 'the class'));
        $changes->add($microphone = HeaderChange::permission('microphone', 'self', 'the class'));
        $changes->add($lastCamera = HeaderChange::permission('camera', [], 'the method'));

        $this->assertSame(['camera' => $lastCamera, 'microphone' => $microphone], $changes->decide(HeaderChange::PERMISSIONS_POLICY));
        $this->assertSame('Replaced by the change made by the method.', $camera->getOutcome());
        $this->assertNull($microphone->getOutcome());
        $this->assertSame([], $changes->decide(HeaderChange::REFERRER_POLICY));
    }

    public function testDropOnlyConcernsItsHeader(): void
    {
        $changes = new HeaderChanges();
        $changes->add($frameOptions = HeaderChange::frameOptions('DENY', 'a test'));
        $changes->add($referrerPolicy = HeaderChange::referrerPolicy('no-referrer', 'a test'));

        $changes->drop(HeaderChange::FRAME_OPTIONS, 'Not sent on redirects.');

        $this->assertSame('Not sent on redirects.', $frameOptions->getOutcome());
        $this->assertNull($referrerPolicy->getOutcome());
    }

    public function testAChangeToABuiltHeaderIsRefused(): void
    {
        $changes = new HeaderChanges();
        $changes->seal(HeaderChange::FRAME_OPTIONS);
        // The other headers are not built yet
        $changes->add(HeaderChange::referrerPolicy('no-referrer', 'a test'));

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageIsOrContains('The X-Frame-Options header of the response is already built: the change made by a template would be lost. Make it before the response is sent.');

        $changes->add(HeaderChange::frameOptions('DENY', 'a template'));
    }
}
