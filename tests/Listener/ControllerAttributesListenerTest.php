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

namespace Nelmio\SecurityBundle\Tests\Listener;

use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChange;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyChanges;
use Nelmio\SecurityBundle\EventListener\ControllerAttributesListener;
use Nelmio\SecurityBundle\HeaderChange\HeaderChange;
use Nelmio\SecurityBundle\HeaderChange\HeaderChanges;
use Nelmio\SecurityBundle\SecurityHeaders;
use Nelmio\SecurityBundle\Tests\Listener\Fixtures\ClassAttributeController;
use Nelmio\SecurityBundle\Tests\Listener\Fixtures\HeaderAttributesController;
use Nelmio\SecurityBundle\Tests\Listener\Fixtures\MethodAttributesController;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

final class ControllerAttributesListenerTest extends TestCase
{
    public function testTheAttributesOfTheClassComeBeforeThoseOfTheMethod(): void
    {
        $changes = $this->readChanges([new ClassAttributeController(), 'show']);

        $this->assertCount(3, $changes);
        $this->assertSame([PolicyChange::ADD, 'frame-src', ['https://player.vimeo.com'], [PolicyChange::ENFORCE, PolicyChange::REPORT]], self::summarize($changes[0]));
        $this->assertSame([PolicyChange::ADD, 'img-src', ['https://img.example.org', 'https://cdn.example.org'], [PolicyChange::ENFORCE]], self::summarize($changes[1]));
        $this->assertSame([PolicyChange::SET, 'upgrade-insecure-requests', true, [PolicyChange::ENFORCE, PolicyChange::REPORT]], self::summarize($changes[2]));
    }

    #[DataProvider('provideControllers')]
    public function testTheChangesNameTheController(callable $controller, string $description): void
    {
        $changes = $this->readChanges($controller);

        $this->assertNotEmpty($changes);
        foreach ($changes as $change) {
            $this->assertSame('#[ContentSecurityPolicy] on '.$description, $change->getOrigin());
        }
    }

    public static function provideControllers(): iterable
    {
        yield 'method' => [[new ClassAttributeController(), 'show'], ClassAttributeController::class.'::show()'];
        yield 'invokable' => [new ClassAttributeController(), ClassAttributeController::class.'::__invoke()'];
        yield 'static method' => [[ClassAttributeController::class, 'showStatic'], ClassAttributeController::class.'::showStatic()'];
        yield 'static method as a string' => [ClassAttributeController::class.'::showStatic', ClassAttributeController::class.'::showStatic()'];
        yield 'closure' => [MethodAttributesController::closure(), 'a closure'];
    }

    public function testAControllerWithoutAttributeChangesNothing(): void
    {
        $request = new Request();
        $this->createListener($request)->onKernelController($this->createControllerEvent([new MethodAttributesController(), 'withoutAttribute'], $request));

        $this->assertNull(PolicyChanges::find($request));
    }

    public function testTheChangesOfASubRequestGoToTheMainResponse(): void
    {
        $mainRequest = new Request();
        $subRequest = new Request();
        $requestStack = new RequestStack();
        $requestStack->push($mainRequest);
        $requestStack->push($subRequest);
        $listener = new ControllerAttributesListener(new SecurityHeaders($requestStack));

        $listener->onKernelController($this->createControllerEvent([ClassAttributeController::class, 'showStatic'], $subRequest, HttpKernelInterface::SUB_REQUEST));

        $this->assertNull(PolicyChanges::find($subRequest));
        $this->assertCount(2, PolicyChanges::of($mainRequest)->all());
    }

    public function testTheHeaderAttributes(): void
    {
        $request = new Request();
        $this->createListener($request)->onKernelController($this->createControllerEvent([new HeaderAttributesController(), 'call'], $request));

        $changes = HeaderChanges::of($request);
        $summary = array_map(static function (HeaderChange $change): array {
            return [$change->getHeader(), $change->describe(), $change->getOrigin()];
        }, $changes->all());
        $origin = HeaderAttributesController::class.'::call()';
        $this->assertSame([
            [HeaderChange::PERMISSIONS_POLICY, 'camera=(self)', '#[PermissionsPolicy] on '.$origin],
            [HeaderChange::PERMISSIONS_POLICY, 'microphone=(self)', '#[PermissionsPolicy] on '.$origin],
            [HeaderChange::PERMISSIONS_POLICY, 'camera=(self "https://meet.example.org")', '#[PermissionsPolicy] on '.$origin],
            [HeaderChange::FRAME_OPTIONS, 'DENY', '#[FrameOptions] on '.$origin],
            [HeaderChange::FRAME_OPTIONS, 'SAMEORIGIN', '#[FrameOptions] on '.$origin],
            [HeaderChange::REFERRER_POLICY, 'no-referrer', '#[ReferrerPolicy] on '.$origin],
        ], $summary);

        // The attribute of the method comes after that of the class, and wins
        $this->assertSame(['SAMEORIGIN'], $changes->decide(HeaderChange::FRAME_OPTIONS)['']->getValue());
        $this->assertSame(['self', 'https://meet.example.org'], $changes->decide(HeaderChange::PERMISSIONS_POLICY)['camera']->getValue());
        $this->assertNull(PolicyChanges::find($request));
    }

    public function testTheReferrerPolicyOfTheMethodWins(): void
    {
        $request = new Request();
        $this->createListener($request)->onKernelController($this->createControllerEvent([new HeaderAttributesController(), 'resetPassword'], $request));

        $this->assertSame(['no-referrer', 'strict-origin-when-cross-origin'], HeaderChanges::of($request)->decide(HeaderChange::REFERRER_POLICY)['']->getValue());
    }

    /**
     * @param 'refusedSource'|'noChange'|'noDirective'|'allowFrom'|'noPermission'|'noFeature'|'refusedAllowlist'|'unknownReferrerPolicy' $method
     */
    #[DataProvider('provideInvalidAttributes')]
    public function testAnInvalidAttributeNamesItsController(string $method, string $attribute, string $message): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageIsOrContains(\sprintf('#[%s] on %s::%s(): %s', $attribute, MethodAttributesController::class, $method, $message));

        $this->readChanges([new MethodAttributesController(), $method]);
    }

    public static function provideInvalidAttributes(): iterable
    {
        yield 'refused source' => ['refusedSource', 'ContentSecurityPolicy', '"\'unsafe-inline\'" cannot be added to the "script-src" CSP directive'];
        yield 'no change' => ['noChange', 'ContentSecurityPolicy', 'the attribute changes nothing: give the sources to add, or the values to set, by directive.'];
        yield 'no directive' => ['noDirective', 'ContentSecurityPolicy', 'the changes are given by directive, as "directive" => value.'];
        yield 'ALLOW-FROM' => ['allowFrom', 'FrameOptions', 'Browsers ignore "ALLOW-FROM"'];
        yield 'no permission' => ['noPermission', 'PermissionsPolicy', 'the attribute changes nothing: give the allowlist of each feature, as "feature" => allowlist.'];
        yield 'no feature' => ['noFeature', 'PermissionsPolicy', 'the allowlists are given by feature, as "feature" => allowlist.'];
        yield 'a refused allowlist' => ['refusedAllowlist', 'PermissionsPolicy', '"none" is not part of an allowlist of the "camera" Permissions-Policy feature'];
        yield 'an unknown referrer policy' => ['unknownReferrerPolicy', 'ReferrerPolicy', 'Unknown referrer policy "never".'];
    }

    /**
     * @return list<PolicyChange>
     */
    private function readChanges(callable $controller): array
    {
        $request = new Request();
        $this->createListener($request)->onKernelController($this->createControllerEvent($controller, $request));

        return PolicyChanges::of($request)->all();
    }

    /**
     * @return array{string, string, list<string>|string|true, list<string>}
     */
    private static function summarize(PolicyChange $change): array
    {
        return [
            $change->getOperation(),
            $change->getDirective(),
            PolicyChange::ADD === $change->getOperation() ? $change->getSources() : $change->getValue(),
            $change->getPolicies(),
        ];
    }

    private function createListener(Request $mainRequest): ControllerAttributesListener
    {
        $requestStack = new RequestStack();
        $requestStack->push($mainRequest);

        return new ControllerAttributesListener(new SecurityHeaders($requestStack));
    }

    private function createControllerEvent(callable $controller, Request $request, int $requestType = HttpKernelInterface::MAIN_REQUEST): ControllerEvent
    {
        return new ControllerEvent($this->createStub(HttpKernelInterface::class), $controller, $request, $requestType);
    }
}
