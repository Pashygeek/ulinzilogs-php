<?php

declare(strict_types=1);

namespace UlinziLogs\Tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use UlinziLogs\Errors;
use UlinziLogs\Guard;
use UlinziLogs\Steps;
use UlinziLogs\Store;

final class GuardTest extends TestCase
{
    private const BROWSER = 'Mozilla/5.0 (X11; Linux) Chrome/140 Safari/537.36';
    private const IP = '41.90.64.1';
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/ulinzi-guard-' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        array_map('unlink', glob($this->dir . '/*') ?: []);
        @rmdir($this->dir);
    }

    private function make(array $rules): Guard
    {
        return new Guard($rules, new Store($this->dir, 'key'));
    }

    private static function limit(array $over = []): array
    {
        return $over + ['id' => 'a', 'path' => '/search', 'max' => 2, 'seconds' => 60];
    }

    public function testPaths(): void
    {
        foreach ([['/a', '/a', true], ['/a', '/a/b', false], ['/a/*', '/a', true], ['/a/*', '/a/b', true], ['/a/*', '/ab', false],
            ['/a*', '/ab', true], ['/*', '/', true], ['/*', '/x/y', true]] as [$rule, $path, $answer]) {
            self::assertSame($answer, Guard::matches($rule, $path), $rule . $path);
        }
    }

    public function testALimitCountsEachAddress(): void
    {
        $guard = $this->make(['limits' => [self::limit()]]);
        $ask = static fn (string $ip = self::IP, string $url = '/Search/?q=1'): ?array => $guard->refuse('GET', $url, $ip, self::BROWSER);
        self::assertNull($ask());
        self::assertNull($ask());
        $refused = $ask();
        self::assertSame(429, $refused['status']);
        self::assertGreaterThan(55, (int) $refused['headers']['Retry-After']);
        self::assertNull($ask('41.90.64.2'));
        self::assertNull($ask(self::IP, '/other'));
        self::assertSame(['limits' => ['a' => 1]], (new Store($this->dir, 'key'))->read('counts'));
    }

    public function testALimitEnds(): void
    {
        $guard = $this->make(['limits' => [self::limit(['max' => 1, 'seconds' => 1])]]);
        $guard->refuse('GET', '/search', self::IP, self::BROWSER);
        self::assertNotNull($guard->refuse('GET', '/search', self::IP, self::BROWSER));
        usleep(1100000);
        self::assertNull($guard->refuse('GET', '/search', self::IP, self::BROWSER));
    }

    public function testOneIpv6HomeIsOneVisitor(): void
    {
        $guard = $this->make(['limits' => [self::limit(['max' => 1])]]);
        self::assertNull($guard->refuse('GET', '/search', '2a02:4780:1:2::1', self::BROWSER));
        self::assertNotNull($guard->refuse('GET', '/search', '2a02:4780:1:2::ffff', self::BROWSER));
    }

    public function testWhoAlwaysPasses(): void
    {
        $guard = $this->make(['limits' => [self::limit(['max' => 1])], 'robots' => ['curl/'], 'nameless' => true, 'allowed' => ['41.90.65.0/24']]);
        for ($i = 0; $i < 4; $i++) {
            foreach (['127.0.0.1', '10.0.0.4', '::1', '41.90.65.7', 'nonsense', ''] as $ip) {
                self::assertNull($guard->refuse('GET', '/search', $ip, 'curl/8'));
            }
            self::assertNull($guard->refuse('OPTIONS', '/search', self::IP, 'curl/8'));
        }
    }

    public function testRobots(): void
    {
        $guard = $this->make(['robots' => ['curl/', 'gptbot'], 'nameless' => true, 'open' => ['/hooks/*']]);
        foreach (['curl/8.1', 'Mozilla/5.0 (compatible; GPTBot/1.2)', '', 'Unknown'] as $agent) {
            self::assertSame(403, $guard->refuse('GET', '/', self::IP, $agent)['status'] ?? null, $agent);
        }
        foreach ([['/', self::BROWSER], ['/hooks/paystack', 'curl/8'], ['/robots.txt', 'GPTBot']] as [$url, $agent]) {
            self::assertNull($guard->refuse('GET', $url, self::IP, $agent));
        }
    }

    public function testUnreadableRulesChangeNothing(): void
    {
        foreach ([[], ['limits' => 'x'], ['limits' => [null, ['id' => 1], self::limit(['max' => 0])]], ['robots' => 5, 'allowed' => [5, 'x']]] as $rules) {
            self::assertNull($this->make($rules)->refuse('GET', '/search', self::IP, 'curl/8'));
        }
    }

    public function testSignupEmails(): void
    {
        foreach ([[['email' => 'a@x.test'], 'x.test'], [['user' => ['Email' => ' a@x.test ']], 'x.test'], [['backup_email' => 'a@y.test', 'email' => 'a@x.test'], 'x.test'],
            [['name' => 'a@x.test'], null], [['email' => 'no'], null], ['a@x.test', null], [null, null]] as [$body, $domain]) {
            self::assertSame($domain, Guard::emailDomain($body));
        }
    }

    public function testNotesAreCleaned(): void
    {
        Steps::begin();
        Steps::add('warning', 'card for amina@example.com was refused, password=hunter2');
        Steps::add('note', 'Authorization: Bearer abc.def.ghi 254712345678');
        self::assertSame(['card for [email] was refused, password=[hidden]', 'Authorization: [hidden] [number]'], array_column(Steps::taken(), 'text'));
        for ($i = 0; $i < 50; $i++) {
            Steps::add('note', 'again');
        }
        self::assertCount(20, Steps::taken());
        self::assertSame('1.4', Steps::release(' 1.4 '));
        self::assertSame('aaaaaaaaaaaa', Steps::release(str_repeat('a', 40)));
    }

    public function testLogLinesCanStayAtHome(): void
    {
        foreach (['false', false, '0'] as $off) {
            Steps::want($off);
            Steps::add('note', 'private');
            self::assertSame([], Steps::taken());
        }
        foreach ([null, 'true', true] as $on) {
            Steps::want($on);
            Steps::add('note', 'fine');
            self::assertCount(1, Steps::taken());
        }
    }

    public function testTheLinesAroundACrash(): void
    {
        $secret_token = 'do-not-send';
        $error = new RuntimeException('no stock');
        $frame = (new Errors(dirname(__DIR__)))->fromException($error)['frames'];
        $frame = array_values(array_filter($frame, static fn (array $f): bool => str_ends_with($f['file'], 'GuardTest.php')))[0];
        $text = implode("\n", $frame['around']['lines']);
        self::assertStringContainsString("new RuntimeException('no stock')", $text);
        self::assertStringNotContainsString('do-not-send', $text);
        self::assertSame($frame['code'], trim($frame['around']['lines'][$frame['line'] - $frame['around']['start']]));
        self::assertNotSame('', $secret_token);
        $hidden = (new Errors(dirname(__DIR__), false))->fromException($error)['frames'];
        self::assertSame([], array_filter(array_column($hidden, 'around')));
    }
}
