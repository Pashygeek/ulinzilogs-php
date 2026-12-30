<?php

declare(strict_types=1);

namespace UlinziLogs\Tests;

use PHPUnit\Framework\TestCase;
use UlinziLogs\Redactor;

final class RedactorTest extends TestCase
{
    public function testSecretsAreHiddenByName(): void
    {
        $out = Redactor::data(['new_password' => 'a', 'accessToken' => 'b', 'user' => ['card-number' => '1', 'monkey' => 'x', 'email' => 'a@b.co']]);
        self::assertSame(['new_password' => '[REDACTED]', 'accessToken' => '[REDACTED]', 'user' => ['card-number' => '[REDACTED]', 'monkey' => 'x', 'email' => 'a@b.co']], $out);
    }

    public function testSecretsAreHiddenByShape(): void
    {
        self::assertSame(['[REDACTED]', '[REDACTED]', '[REDACTED]', '254712345678'], Redactor::data([
            'eyJhbGciOiJI.eyJzdWIiOiIx.abc_def', 'Bearer abc', '4242 4242 4242 4242', '254712345678',
        ]));
    }

    public function testUrlKeepsTheAttackAndHidesTheSecret(): void
    {
        self::assertSame(
            'http://x.io/a?id=1%27%20OR+1&token=%5BREDACTED%5D&email[$ne]=1',
            Redactor::url('http://x.io/a?id=1%27%20OR+1&token=abc&email[$ne]=1#top'),
        );
        self::assertStringNotContainsString('hunter2', Redactor::url('http://sam:hunter2@x.io/'));
    }

    public function testSecretHeadersAreDropped(): void
    {
        $out = Redactor::headers(['authorization' => 'Bearer x', 'cookie' => 'a', 'x-api-key' => 'k', 'php-auth-pw' => 'p', 'accept' => '*/*', 'referer' => 'http://a/?token=1']);
        self::assertSame(['accept' => '*/*', 'referer' => 'http://a/?token=%5BREDACTED%5D'], $out);
    }

    public function testHugeAndDeepInputStaysSmall(): void
    {
        $deep = 'x';
        for ($i = 0; $i < 500; $i++) {
            $deep = [$deep];
        }
        $out = Redactor::data(['deep' => $deep, 'wide' => array_fill(0, 100000, 'y'), 'long' => str_repeat('z', 1000000)]);
        self::assertLessThan(8000, strlen((string) json_encode($out)));
    }

    public function testBrokenJsonIsStillReported(): void
    {
        self::assertSame('{"a": "<script>', Redactor::text('{"a": "<script>', 'application/json'));
    }
}
