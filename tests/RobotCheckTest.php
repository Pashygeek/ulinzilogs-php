<?php

declare(strict_types=1);

namespace UlinziLogs\Tests;

use PHPUnit\Framework\TestCase;
use UlinziLogs\RobotCheck;

final class RobotCheckTest extends TestCase
{
    public function testNoSpellingWalksAroundAGuardedPage(): void
    {
        foreach (['https://x.test/login', '/LOGIN/', '//login', '/%6cogin?a=1', '/login;v=1', '/index.php/login'] as $url) {
            self::assertTrue(RobotCheck::guards(['/login'], 'post', $url), $url);
        }
        foreach ([['GET', '/login'], ['POST', '/login/help'], ['OPTIONS', '/login']] as [$method, $url]) {
            self::assertFalse(RobotCheck::guards(['/login'], $method, $url), $url);
        }
        self::assertFalse(RobotCheck::guards([], 'POST', '/login'));
    }

    public function testAnswersAreFoundWhereverThePagePutThem(): void
    {
        $one = 'uc1.1800000000.16.' . str_repeat('a', 32) . '.' . str_repeat('b', 32) . '.0.12345';
        $two = 'uc1.1800000000.16.' . str_repeat('c', 32) . '.' . str_repeat('d', 32) . '.0.678';
        self::assertSame([$one], RobotCheck::answers(['x-ulinzi-check' => $one], null));
        self::assertSame([$one, $two], RobotCheck::answers(['cookie' => "sid=1; ulinzi_check={$two}"], ['a' => ['ulinzi-check' => $one]]));
        self::assertSame([], RobotCheck::answers(['cookie' => 'ulinzi_check=hello'], "\xff"));
    }
}
