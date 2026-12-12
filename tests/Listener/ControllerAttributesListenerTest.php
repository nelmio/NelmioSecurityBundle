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
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\Kernel;

final class ControllerAttributesListenerTest extends TestCase
{
    public function testTheAttributesOfTheClassComeBeforeThoseOfTheMethod(): void
    {
        $this->requireControllerAttributes();

        $changes = $this->readChanges([new ClassAttributeController(), 'show']);

        $this->assertCount(3, $changes);
        $this->assertSame([PolicyChange::ADD, 'frame-src', ['https://player.vimeo.com'], [PolicyChange::ENFORCE, PolicyChange::REPORT]], self::summarize($changes[0]));
        $this->assertSame([PolicyChange::ADD, 'img-src', ['https://img.example.org', 'https://cdn.example.org'], [PolicyChange::ENFORCE]], self::summarize($changes[1]));
        $this->assertSame([PolicyChange::SET, 'upgrade-insecure-requests', true, [PolicyChange::ENFORCE, PolicyChange::REPORT]], self::summarize($changes[2]));
    }

    /**
     * @dataProvider provideControllers
     */
    public function testTheChangesNameTheController(callable $controller, string $description): void
    {
        $this->requireControllerAttributes();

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
        $this->requireControllerAttributes();

        $request = new Request();
        $this->createListener($request)->onKernelController($this->createControllerEvent([new MethodAttributesController(), 'withoutAttribute'], $request));

        $this->assertNull(PolicyChanges::find($request));
    }

    public function testTheChangesOfASubRequestGoToTheMainResponse(): void
    {
        $this->requireControllerAttributes();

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
        $this->requireControllerAttributes();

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
        $this->requireControllerAttributes();

        $request = new Request();
        $this->createListener($request)->onKernelController($this->createControllerEvent([new HeaderAttributesController(), 'resetPassword'], $request));

        $this->assertSame(['no-referrer', 'strict-origin-when-cross-origin'], HeaderChanges::of($request)->decide(HeaderChange::REFERRER_POLICY)['']->getValue());
    }

    /**
     * @dataProvider provideInvalidAttributes
     *
     * @param 'refusedSource'|'noChange'|'noDirective'|'allowFrom'|'noPermission'|'noFeature'|'refusedAllowlist'|'unknownReferrerPolicy' $method
     */
    public function testAnInvalidAttributeNamesItsController(string $method, string $attribute, string $message): void
    {
        $this->requireControllerAttributes();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('#[%s] on %s::%s(): %s', $attribute, MethodAttributesController::class, $method, $message));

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
     * @dataProvider provideControllers
     */
    public function testAnAttributeNeedsSymfony62(callable $controller, string $description): void
    {
        $this->requirePhp8();

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage(\sprintf('The #[ContentSecurityPolicy] attribute on %s needs Symfony 6.2 or later, which reads the attributes of controllers: this application runs Symfony %s. Call the %s service from the controller instead.', $description, Kernel::VERSION, SecurityHeaders::class));

        $request = new Request();
        $this->createListener($request, false)->onKernelController($this->createControllerEvent($controller, $request));
    }

    public function testAHeaderAttributeNeedsSymfony62(): void
    {
        $this->requirePhp8();

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage(\sprintf('The #[PermissionsPolicy] attribute on %s::resetPassword() needs Symfony 6.2 or later', HeaderAttributesController::class));

        $request = new Request();
        $this->createListener($request, false)->onKernelController($this->createControllerEvent([new HeaderAttributesController(), 'resetPassword'], $request));
    }

    public function testAControllerWithoutAttributeRunsBeforeSymfony62(): void
    {
        $request = new Request();
        $this->createListener($request, false)->onKernelController($this->createControllerEvent([new MethodAttributesController(), 'withoutAttribute'], $request));

        $this->assertNull(PolicyChanges::find($request));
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

    private function createListener(Request $mainRequest, ?bool $attributesSupported = null): ControllerAttributesListener
    {
        $requestStack = new RequestStack();
        $requestStack->push($mainRequest);

        return new ControllerAttributesListener(new SecurityHeaders($requestStack), $attributesSupported);
    }

    private function createControllerEvent(callable $controller, Request $request, int $requestType = HttpKernelInterface::MAIN_REQUEST): ControllerEvent
    {
        return new ControllerEvent($this->createStub(HttpKernelInterface::class), $controller, $request, $requestType);
    }

    private function requireControllerAttributes(): void
    {
        $this->requirePhp8();

        // @phpstan-ignore function.alreadyNarrowedType (Symfony 5.4 to 6.1 have no ControllerEvent::getAttributes())
        if (!method_exists(ControllerEvent::class, 'getAttributes')) {
            $this->markTestSkipped('Requires symfony/http-kernel 6.2 or newer.');
        }
    }

    private function requirePhp8(): void
    {
        if (\PHP_VERSION_ID < 80000) {
            $this->markTestSkipped('Requires PHP 8, which reads attributes.');
        }
    }
}
